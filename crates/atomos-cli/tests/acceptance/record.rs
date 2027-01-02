// SPDX-License-Identifier: Apache-2.0

//! The build's record held to what the build wrote: every file the record
//! names, the SBOM, and what the build said it built.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::building::output;
use crate::common::summary::report_line;

/// Every file the build wrote is the one its record names, by size and by
/// hash, and the report names it: the UKI, the system for a slot and its
/// verity partition (decision 0061), and the boot loader.
pub(crate) fn every_file_is_the_one_the_record_names(record: &str, at: &Path, said: &str) {
    let manifest: atomos_json::Value = atomos_json::from_str(record).expect("the record is JSON");
    for (format, file, bytes) in
        each_file_is_the_one_recorded(&manifest, |ending| output(at, ending))
    {
        let row = report_line(said, named_for(&format).1);
        assert!(
            row.contains(&format!("({bytes} bytes)")) && row.ends_with(&file.display().to_string()),
            "{format}: the report names the file and its size: {row}"
        );
    }
}

/// The build of the machine `machine` whose files are named after the stem
/// `stem` -- `<stem>.efi` and the rest, its record `<stem>.manifest.json`
/// -- wrote what its record says: the record is the machine's, and every
/// file it names is beside it, the one it names by size and by hash.
pub(crate) fn every_file_beside_the_record_is_the_one_it_names(stem: &Path, machine: &str) {
    let beside = |ending: &str| {
        let mut name = stem.as_os_str().to_owned();
        name.push(".");
        name.push(ending);
        PathBuf::from(name)
    };
    let at = beside("manifest.json");
    let record = std::fs::read_to_string(&at)
        .unwrap_or_else(|error| panic!("{}: {}", at.display(), atomos_error::said(&error)));
    let manifest: atomos_json::Value = atomos_json::from_str(&record).expect("the record is JSON");
    assert_eq!(
        manifest["configuration"],
        machine,
        "{} is the record of {machine}",
        at.display()
    );
    each_file_is_the_one_recorded(&manifest, beside);
}

/// That every file the record `manifest` names, where `file` says each
/// format's file is by its ending, is the one it names, by size and by
/// hash: answers each by its format, its file and its size.
fn each_file_is_the_one_recorded(
    manifest: &atomos_json::Value,
    file: impl Fn(&str) -> PathBuf,
) -> Vec<(String, PathBuf, u64)> {
    let outputs = manifest["outputs"].as_array().expect("a list of files");
    assert!(!outputs.is_empty(), "a build writes something");
    outputs
        .iter()
        .map(|written| {
            let format = written["format"].as_str().expect("a format");
            let (ending, _) = named_for(format);
            let file = file(ending);
            let digest = sha256_of(&file);
            assert_eq!(
                written["sha256"], digest,
                "{format}: the file is the one recorded"
            );
            let bytes = std::fs::metadata(&file).expect("there").len();
            assert_eq!(written["bytes"], bytes, "{format}");
            (format.to_owned(), file, bytes)
        })
        .collect()
}

/// The ending of the file the record's entry of `format` is about, and the
/// label of its row in the report: the system for a slot is
/// `<name>.root.raw`, its verity partition `<name>.root-verity.raw`, and the
/// report calls them the system and its verity (decision 0061).
fn named_for(format: &str) -> (&str, &str) {
    match format {
        "uki" => ("efi", format),
        "root" => ("root.raw", "system"),
        "root-verity" => ("root-verity.raw", "verity"),
        "loader" => ("loader.efi", "loader"),
        other => (other, other),
    }
}

/// The SHA-256 of a file, as `sha256sum` says; a file that is not there is
/// said, never an empty digest.
fn sha256_of(file: &Path) -> String {
    let out = atomos_testkit::run::command("sha256sum")
        .arg(file)
        .output()
        .expect("sha256sum runs");
    assert!(
        out.status.success(),
        "sha256sum {}: {}",
        file.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    let digest = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned();
    assert_eq!(digest.len(), 64, "a SHA-256 for {}", file.display());
    digest
}

/// Every copy the record names (`files`, roadmap M4.105) is a component of
/// the bill: one file by the SHA-256 the record has of it, a tree as data
/// holding each of its files by theirs, and each document its supplier
/// attached referred to by its type and SHA-256, never nested.
fn what_the_configuration_copied_is_in_the_bill(
    components: &[atomos_json::Value],
    record: &atomos_json::Value,
) {
    let sha256 = |component: &atomos_json::Value| component["hashes"][0]["content"].clone();
    for copied in record["copied"].as_array().expect("the copies") {
        let component = components
            .iter()
            .find(|component| component["name"] == copied["to"])
            .unwrap_or_else(|| panic!("{} is not in the bill", copied["to"]));
        let files = copied["files"].as_array().expect("its files");
        if copied["tree"] == true {
            let within: Vec<_> =
                component["components"]
                    .as_array()
                    .map_or_else(Vec::new, |within| {
                        within
                            .iter()
                            .map(|one| (one["name"].clone(), sha256(one)))
                            .collect()
                    });
            let recorded: Vec<_> = files
                .iter()
                .map(|file| (file["path"].clone(), file["sha256"].clone()))
                .collect();
            assert_eq!((&component["type"], within), (&"data".into(), recorded));
        } else {
            assert_eq!(
                (&component["type"], sha256(component)),
                (&"file".into(), files[0]["sha256"].clone())
            );
        }
        let referred: Vec<_> =
            component["externalReferences"]
                .as_array()
                .map_or_else(Vec::new, |references| {
                    references
                        .iter()
                        .map(|reference| (reference["type"].clone(), sha256(reference)))
                        .collect()
                });
        let attached: Vec<_> = copied["documents"]
            .as_array()
            .map_or_else(Vec::new, |documents| {
                documents
                    .iter()
                    .map(|document| (document["kind"].clone(), document["sha256"].clone()))
                    .collect()
            });
        assert_eq!(referred, attached, "{}", copied["to"]);
    }
}

/// The bill of materials says what the finished image holds (Q-084,
/// decision 0162, roadmap M4.102), and is CycloneDX as its schema has it
/// (decision 0119): the image by its digest, and every other file the build
/// wrote; every package the record names but those of the tooling taken
/// out, each with the checksum the record has for it -- exactly those the
/// image's own list of its packages names, and none whose program the
/// image lacks; the tooling as what formed the image; and every program and
/// tree atomos laid ([`what_atomos_laid_is_in_the_bill_as_the_image_holds_it`]).
pub(crate) fn the_sbom_is_the_records(sbom: &str, record: &str, at: &Path) {
    let sbom: atomos_json::Value = atomos_json::from_str(sbom).expect("the SBOM is JSON");
    let record: atomos_json::Value = atomos_json::from_str(record).expect("the record is JSON");
    assert_eq!(sbom["bomFormat"], "CycloneDX");
    // The version of the schema it is held to below.
    assert_eq!(sbom["specVersion"], atomos_cyclonedx::VERSION);
    let schema = atomos_cyclonedx::published()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let violations = schema
        .violations(&sbom)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(violations.is_empty(), "{violations:#?}");
    assert_eq!(
        sbom["metadata"]["component"]["hashes"][0]["content"],
        record["image"]["sha256"]
    );
    let components = sbom["components"].as_array().expect("components");
    let beside = record["outputs"]
        .as_array()
        .expect("a list of files")
        .iter()
        .filter(|output| output["format"] != "uki")
        .count();
    assert_eq!(
        components
            .iter()
            .filter(|component| component["type"] == "file"
                && !component["bom-ref"]
                    .as_str()
                    .is_some_and(|reference| reference.starts_with("copied-")))
            .count(),
        beside,
        "every file that goes with the image"
    );
    what_the_configuration_copied_is_in_the_bill(components, &record);
    let system = output(at, "root.raw");
    the_bill_s_packages_are_the_image_s(components, &sbom, &record, &system);
    what_atomos_laid_is_in_the_bill_as_the_image_holds_it(components, &record, (at, &system));
    the_bill_scans_to_a_verdict(at, &record);
}

/// The bill of the image built in `at`, `image.cdx.json`, read as the scan
/// reads it: as atomos's, the record of the build beside it naming its
/// digest (roadmap M4.105).
pub(crate) fn read_as_built(at: &Path) -> atomos_scan::scanning::Scanned {
    let written: BTreeSet<atomos_security_documents::evidence::Digest> =
        atomos_engine::manifest::bills_written(
            &std::fs::read(at.join("image.manifest.json")).expect("the record"),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .iter()
        .map(|sha256| sha256.parse().expect("a SHA-256"))
        .collect();
    let read = std::fs::read(at.join("image.cdx.json")).expect("the bill");
    assert!(
        written.contains(&atomos_security_documents::evidence::Digest::of(&read)),
        "the record names the bill its build wrote"
    );
    atomos_scan::scanning::Scanned::read("image.cdx.json", &read, &written)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Every feed a scan of `scanned` takes, as the scan's own fixtures'
/// publishers publish them, fetched into a cache of the test's in `at` on
/// the loopback: the report naming them, which `--feeds` takes them by,
/// and the cache.
pub(crate) fn feeds_kept(
    at: &Path,
    scanned: &atomos_scan::scanning::Scanned,
) -> (std::path::PathBuf, std::path::PathBuf) {
    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_scan::fetch::{Keeper, Taking};
    use atomos_scan::scanning;
    use atomos_testkit::published::{Published, YEARS};

    let published =
        Published::feeds(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../atomos-scan/data/feeds"));
    let client = atomos_https::Client::trusting_only(
        atomos_http_agent::policy::SCAN,
        published.pem(),
        atomos_cryptography::tls::revocation::Authority::Project,
        Checked::Not(Unchecked::TestAuthority),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    .reaching(&published.url("/"));
    let cache = at.join("scan-cache");
    let keeper = Keeper::open(
        &cache.join("scan"),
        &atomos_cache::usage::Usage::new(),
        client,
        atomos_scan::feeds::Addresses {
            tracker: published.url("/tracker/data/json"),
            osv: published.url("/osv"),
            nvd: published.url("/nvd"),
            kev: published.url("/kev.json"),
            epss: published.url("/epss/current.csv.gz"),
            chromiumdash: published.url(atomos_testkit::published::CHROMIUMDASH),
        },
        atomos_scan::confined::Reader::at(crate::common::released::alone()),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let one = std::slice::from_ref(scanned);
    let feeds = keeper
        .feeds(
            &scanning::ecosystem(one),
            &scanning::packages(one),
            &scanning::crates(one),
            &scanning::modules(one),
            &Taking::Live,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (_, assessing) = keeper
        .assessments(
            &BTreeSet::new(),
            &YEARS.into_iter().collect(),
            &Taking::Live,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Google's releases of Chromium, where the image holds a browser: the
    // kiosk's (roadmap M4.257).
    let releases = scanning::holds_a_browser(one).then(|| {
        keeper
            .releases(&Taking::Live)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .taken
    });
    let named: Vec<_> = feeds
        .taken
        .into_iter()
        .chain(assessing)
        .chain(releases)
        .map(|taken| taken.kept)
        .collect();
    let report = at.join("scan-feeds.json");
    std::fs::write(
        &report,
        atomos_json::json!({"result": {"feeds": named, "images": []}, "findings": []}).to_string(),
    )
    .expect("the report of the feeds");
    (report, cache)
}

/// A scan of the bill reaches a verdict (roadmap M4.117): every component
/// of the finished image is one a feed covers -- each Debian package by its
/// source package, a package atomos built by its upstream, each crate of
/// atomos's programs by OSV's records of `crates.io` -- so `atomos scan`
/// says nothing not assessed and exits with a verdict, 0 or 4, never 3.
/// Against the scan's own fixtures, as their publishers publish them,
/// fetched into a cache of the test's on the loopback and named by a report
/// `--feeds` takes them by: the verdict is the bill's, not today's feeds'.
/// And an image whose `record` names Chromium's package -- the kiosk's --
/// is said with one browser, held to the newest release of Google's
/// listing; any other with none (roadmap M4.257). Unassessed, nothing but
/// what k3s's binary carries, where the image lays it (M24.74).
fn the_bill_scans_to_a_verdict(at: &Path, record: &atomos_json::Value) {
    use atomos_scan::scanning;

    let bill = at.join("image.cdx.json");
    let scanned = read_as_built(at);
    let crates = scanning::crates(std::slice::from_ref(&scanned));
    assert!(!crates.is_empty(), "the crates of atomos's programs");
    let (report, cache) = feeds_kept(at, &scanned);
    let out = crate::common::atomos()
        .args(["scan".as_ref(), "--feeds".as_ref(), report.as_os_str()])
        .args(["--cache".as_ref(), cache.as_os_str()])
        .args([
            "--bill-of-materials".as_ref(),
            bill.as_os_str(),
            "--json".as_ref(),
        ])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        matches!(out.status.code(), Some(0 | 4)),
        "a verdict, not {:?}:\n{said}",
        out.status.code()
    );
    let answered: atomos_json::Value =
        atomos_json::from_slice(&out.stdout).expect("the report is JSON");
    let image = &answered["result"]["images"][0];
    // Nothing unassessed but what k3s's binary carries unread, where the
    // build laid it -- read from its record by the download's name: the
    // programs its data archive unpacks, said by the bill's own words until
    // each is built with its record (roadmap M24.74).
    let lays_k3s = record["downloaded"].as_array().is_some_and(|downloaded| {
        downloaded
            .iter()
            .any(|download| download["name"] == atomos_modules::k3s::BINARY_NAME)
    });
    let unassessed = if lays_k3s {
        atomos_json::json!([{
            "component": atomos_modules::k3s::BINARY_NAME,
            "reason": "carried",
            "why": atomos_modules::k3s::CARRIED,
        }])
    } else {
        atomos_json::json!([])
    };
    assert_eq!(image["unassessed"], unassessed, "{said}");
    // What the build laid, read from its record by the package's name and
    // never through the scan's own list of browsers: Chromium, held to the
    // newest release of the listing the scan was given.
    let lays_chromium = record["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .any(|package| package["name"] == "chromium");
    let browsers = image["browsers"].as_array().expect("the browsers");
    if lays_chromium {
        assert_eq!(browsers.len(), 1, "one browser: {said}");
        let lag = &browsers[0];
        assert_eq!(
            (&lag["browser"], &lag["newest"]["version"]),
            (
                &atomos_json::json!("Chromium"),
                &atomos_json::json!(listing_s_newest())
            ),
            "{lag}"
        );
        assert!(
            lag["package"]
                .as_str()
                .is_some_and(|package| package.starts_with("chromium ")),
            "{lag}"
        );
    } else {
        assert_eq!(browsers.len(), 0, "no browser: {said}");
    }
    assert!(
        image["assessed"]["source_packages"].as_u64() > Some(0)
            && image["assessed"]["crates"].as_u64() == Some(scanned.subjects.crates.len() as u64),
        "{}",
        image["assessed"]
    );
    // One finding for what is unassessed, k3s's carried programs, where
    // the build laid it; none where it did not.
    assert_eq!(
        answered["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .filter(|finding| finding["id"] == "not-assessed")
            .count(),
        usize::from(lays_k3s),
        "{said}"
    );
}

/// The version of the newest release of Google's listing the scan's
/// fixtures hold, read from the listing as Google wrote it: the release
/// with the latest `time`.
fn listing_s_newest() -> String {
    let listing: atomos_json::Value = atomos_json::from_slice(
        &std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../atomos-scan/data/feeds/chromium-releases.json"),
        )
        .expect("the listing"),
    )
    .expect("JSON");
    let newest = listing
        .as_array()
        .expect("releases")
        .iter()
        .max_by_key(|release| release["time"].as_u64())
        .expect("a release");
    newest["version"].as_str().expect("a version").to_owned()
}

/// The bill's packages are those the finished image holds: every package
/// the record names but those of the tooling taken out, each with the
/// checksum the record has for it -- exactly those the image's own list of
/// its packages names, and none whose program `system` lacks -- and the
/// tooling taken out is what formed the image.
fn the_bill_s_packages_are_the_image_s(
    components: &[atomos_json::Value],
    sbom: &atomos_json::Value,
    record: &atomos_json::Value,
    system: &Path,
) {
    let packages_of = |listed: &[atomos_json::Value]| -> Vec<atomos_json::Value> {
        listed
            .iter()
            .filter(|listed| {
                listed["purl"]
                    .as_str()
                    .is_some_and(|purl| purl.starts_with("pkg:deb/"))
            })
            .cloned()
            .collect()
    };
    let named = |listed: &[atomos_json::Value]| -> BTreeSet<String> {
        listed
            .iter()
            .map(|listed| listed["name"].as_str().expect("a name").to_owned())
            .collect()
    };
    let removed: BTreeSet<String> = record["tooling"]["removed"]
        .as_array()
        .expect("the tooling taken out")
        .iter()
        .map(|name| name.as_str().expect("a name").to_owned())
        .collect();
    let held: Vec<&atomos_json::Value> = record["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .filter(|package| !removed.contains(package["name"].as_str().expect("a name")))
        .collect();
    let packaged = packages_of(components);
    assert_eq!(
        packaged.len(),
        held.len(),
        "every package the image holds, and none it does not"
    );
    for package in held {
        let listed = packaged
            .iter()
            .find(|listed| {
                listed["name"] == package["name"] && listed["version"] == package["version"]
            })
            .unwrap_or_else(|| panic!("{} is in the image and not the SBOM", package["name"]));
        assert_eq!(
            listed["hashes"][0]["content"], package["sha256"],
            "{}",
            package["name"]
        );
    }
    let formed = sbom["formulation"][0]["components"]
        .as_array()
        .map_or_else(BTreeSet::new, |formed| named(&packages_of(formed)));
    assert_eq!(formed, removed, "the tooling taken out formed the image");
    // The image's own list of its packages, which every claim that asked
    // dpkg asks (decision 0064): the system's packages of the bill.
    let list = atomos_testkit::run::command("/usr/bin/unsquashfs")
        .args(["-cat"])
        .arg(system)
        .arg(atomos_config::expectations::PACKAGE_LIST.trim_start_matches('/'))
        .output()
        .expect("unsquashfs runs");
    assert!(
        list.status.success(),
        "{}",
        String::from_utf8_lossy(&list.stderr)
    );
    let listed: BTreeSet<String> = String::from_utf8_lossy(&list.stdout)
        .lines()
        .filter_map(|line| line.strip_prefix("Package: "))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        named(&packaged),
        listed,
        "the bill's packages are the image's"
    );
    // And not by the list alone, which the record writes too: the program
    // of each tool taken out is not in the system.
    let programs = atomos_testkit::run::command("/usr/bin/unsquashfs")
        .args(["-lc"])
        .arg(system)
        .arg("usr/bin")
        .output()
        .expect("unsquashfs runs");
    let programs = String::from_utf8_lossy(&programs.stdout);
    for (package, program) in [("apt", "usr/bin/apt"), ("dpkg", "usr/bin/dpkg")] {
        assert_eq!(
            programs
                .lines()
                .any(|line| line.ends_with(&format!("/{program}"))),
            !removed.contains(package),
            "{program}: in the system exactly while {package} is in the bill"
        );
    }
}

/// Where the programs atomos lays in the system are, which no package's
/// are.
const PROGRAMS: &str = "usr/lib/atomos";

/// Every program and tree the record says atomos laid is a component of
/// `components` with the SHA-256 the record names, and that is the SHA-256
/// of what the image holds there: read out of `system` by squashfs-tools,
/// or for the initramfs's program, the one the release ships. And no
/// program lies in [`PROGRAMS`] that the record does not say atomos laid.
/// That the program `name`'s `component` of the bill names within it the
/// crates of the list the effect stage wrote beside the programs it handed
/// the build, as a release lays it (ci/release-flags.sh's
/// `release_lay`), each a crate of crates.io at its version, with its
/// SHA-256 and scope -- and says nothing of crates not known.
fn built_from_the_list_beside_it(component: &atomos_json::Value, name: &str) {
    let list = atomos_engine::sbom::crates::list(&atomos_testkit::measured::programs(), name);
    let text = std::fs::read_to_string(&list).unwrap_or_else(|error| {
        panic!(
            "{}: {}. The effect stage writes it; running this test by hand needs\n  \
             {}",
            list.display(),
            atomos_error::said(&error),
            crate::common::released::lay()
        )
    });
    let listed = atomos_engine::sbom::crates::read(&text)
        .unwrap_or_else(|error| panic!("{}: {}", list.display(), atomos_error::said(&error)));
    let within: Vec<[String; 5]> = component["components"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|linked| {
            [
                &linked["name"],
                &linked["version"],
                &linked["hashes"][0]["content"],
                &linked["scope"],
                &linked["purl"],
            ]
            .map(|field| field.as_str().expect("a string").to_owned())
        })
        .collect();
    let expected: Vec<[String; 5]> = listed
        .iter()
        .map(|linked| {
            [
                linked.name.clone(),
                linked.version.clone(),
                linked.sha256.clone(),
                linked.scope.word().to_owned(),
                format!(
                    "pkg:cargo/{}@{}",
                    linked.name,
                    linked.version.replace('+', "%2B")
                ),
            ]
        })
        .collect();
    assert_eq!(within, expected, "{name}: the crates of its list");
    assert!(
        !component["properties"]
            .as_array()
            .expect("its properties")
            .iter()
            .any(|property| property["name"] == atomos_security_documents::cyclonedx::CRATES),
        "{name}: its crates are known"
    );
}

fn what_atomos_laid_is_in_the_bill_as_the_image_holds_it(
    components: &[atomos_json::Value],
    record: &atomos_json::Value,
    (at, system): (&Path, &Path),
) {
    let laid = record["laid"].as_array().expect("what atomos laid");
    assert!(
        laid.iter().any(|laid| laid["name"] == "atomos-init"),
        "every image starts atomos-init"
    );
    let mut hashes: Vec<(String, String)> = Vec::new();
    for laid in laid {
        let name = laid["name"].as_str().expect("a name");
        let component = components
            .iter()
            .find(|component| {
                component["name"] == name
                    && component["bom-ref"]
                        .as_str()
                        .is_some_and(|reference| reference.starts_with("laid-"))
            })
            .unwrap_or_else(|| panic!("{name} is laid and not in the SBOM"));
        let files = laid["files"].as_array().expect("its files");
        let recorded: Vec<(String, String)> = files
            .iter()
            .map(|file| {
                ["path", "sha256"].map(|field| file[field].as_str().expect("a string").to_owned())
            })
            .map(|[path, sha256]| (path, sha256))
            .collect();
        if laid["kind"] == "tree" || laid["kind"] == "firmware" {
            // A tree's files, and a release's firmware's, are within it. A
            // tree laid with none of its files -- a graphical kiosk's
            // desktop, the compositor alone -- lists none: CycloneDX leaves
            // an empty list out.
            let within: Vec<(String, String)> = component["components"]
                .as_array()
                .map_or(&[][..], Vec::as_slice)
                .iter()
                .map(|file| {
                    (
                        file["name"].as_str().expect("a path").to_owned(),
                        file["hashes"][0]["content"]
                            .as_str()
                            .expect("a hash")
                            .to_owned(),
                    )
                })
                .collect();
            assert_eq!(within, recorded, "{name}");
        } else {
            assert_eq!(component["hashes"][0]["content"], recorded[0].1, "{name}");
        }
        if laid["kind"] == "program" {
            built_from_the_list_beside_it(component, name);
        }
        if laid["part"] == "initramfs" {
            assert_eq!(
                recorded[0].1,
                sha256_of(&super::building::shipped(name)),
                "{name}: the program the release ships"
            );
            // Its further files lie in the system: atomos-init's copy in
            // the root of a machine with a screen (decision 0269).
            hashes.extend(recorded.into_iter().skip(1));
        } else {
            hashes.extend(recorded);
        }
    }
    // Out of the system in one reading: the directory of atomos's programs
    // whole, and every other file laid.
    let scratch = tempfile::Builder::new()
        .prefix("laid-")
        .tempdir_in(at)
        .expect("a directory of the test's own");
    let unpacked = scratch.path().join("root");
    let elsewhere = hashes
        .iter()
        .map(|(path, _)| path.trim_start_matches('/'))
        .filter(|path| !path.starts_with(&format!("{PROGRAMS}/")));
    let out = atomos_testkit::run::command("/usr/bin/unsquashfs")
        .args(["-no-xattrs", "-quiet", "-match", "-d"])
        .arg(&unpacked)
        .arg(system)
        .arg(PROGRAMS)
        .args(elsewhere)
        .output()
        .expect("unsquashfs runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for (path, sha256) in &hashes {
        assert_eq!(
            &sha256_of(&unpacked.join(path.trim_start_matches('/'))),
            sha256,
            "{path}: what the image holds is what the bill names"
        );
    }
    no_program_is_there_unlaid(&unpacked, &hashes);
}

/// No program lies in [`PROGRAMS`] of the system unpacked at `unpacked`
/// that is not among `hashes`, what the record says atomos laid there.
fn no_program_is_there_unlaid(unpacked: &Path, hashes: &[(String, String)]) {
    let laid_there: BTreeSet<&str> = hashes.iter().map(|(path, _)| path.as_str()).collect();
    let mut directories = vec![unpacked.join(PROGRAMS)];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).expect("a directory unpacked") {
            let entry = entry.expect("an entry");
            let (path, kind) = (entry.path(), entry.file_type().expect("its type"));
            if kind.is_dir() {
                directories.push(path);
                continue;
            }
            let program = kind.is_file()
                && std::fs::read(&path)
                    .expect("a file unpacked")
                    .starts_with(b"\x7fELF");
            let place = format!(
                "/{}",
                path.strip_prefix(unpacked).expect("beneath").display()
            );
            assert!(
                !program || laid_there.contains(place.as_str()),
                "{place}: a program atomos's directory holds that the record does not say it laid"
            );
        }
    }
}

/// The exact size a summary gives in parentheses: `212 MB (211534336 bytes)`.
fn bytes_in(value: &str) -> u64 {
    value
        .rsplit_once('(')
        .and_then(|(_, inside)| inside.strip_suffix(" bytes)"))
        .and_then(|bytes| bytes.parse().ok())
        .unwrap_or_else(|| panic!("no size in bytes in {value:?}"))
}

/// What the report says about the file is the file, and what it needs of a
/// machine is what its record, `record`, says -- of a build of a member of
/// its site's cluster where `member` says so, as its configuration does.
pub(crate) fn the_build_said_what_it_built(
    said: &str,
    image: &[u8],
    (record, member): (&str, bool),
) {
    assert_eq!(
        bytes_in(&report_line(said, "Boot image")),
        image.len() as u64,
        "the size a person is told is the file they get"
    );
    // The system is in its slot (decisions 0061, 0063), which the command
    // line names by its root hash.
    let cmdline = String::from_utf8_lossy(
        atomos_image::uki::carried(image, atomos_image::uki::Section::Cmdline)
            .expect("a command line"),
    )
    .into_owned();
    assert!(
        cmdline
            .split_ascii_whitespace()
            .any(|word| word.starts_with("roothash=")),
        "the command line names its slot: {cmdline}"
    );
    // The memory it needs (Q-289, decision 0099): what its record says --
    // the image three times and the rest of the machine, and each part it
    // carries (measurement 0240), a member's k3s among them -- in quarters
    // of a gibibyte, raised to the floor its world carries, where it is held
    // to one (Q-513).
    let recorded: atomos_json::Value = atomos_json::from_str(record).expect("the record is JSON");
    let needs: atomos_hardware::requirements::Requirements =
        atomos_json::from_value(recorded["requirements"].clone())
            .expect("the record says what the image needs");
    let system = atomos_config::requirements::memory(image.len() as u64) >> 20;
    // A member of a site's cluster runs k3s beside the system: two
    // processors at the least, four recommended (decision 0148, measurement
    // 0136).
    let processors = if member { "2; 4 recommended" } else { "1" };
    let world =
        atomos_image::uki::carried(image, atomos_image::uki::Section::World).expect("a world");
    let floor = atomos_config::expectations::wire::world_read(
        std::str::from_utf8(world).expect("its world is text"),
    )
    .expect("its world reads")
    .floor
    .map_or(0, |floor| floor.memory >> 20);
    let mebibytes = needs.minimum.memory >> 20;
    assert!(
        mebibytes >= system.max(floor) && mebibytes.is_multiple_of(256),
        "{mebibytes} MiB, where the system alone needs {system} and the floor is {floor}"
    );
    let needed = atomos_quantity_notation::Memory(needs.minimum.memory).written_rounded(
        atomos_quantity_notation::Rounding::Up,
        &atomos_quantity_notation::Notation::ENGLISH,
    );
    assert!(
        report_line(said, "Memory").starts_with(&format!("{needed} to boot and run")),
        "{}",
        report_line(said, "Memory")
    );
    // And the rest of what it needs of a machine, the floor of every one
    // (Q-343): one processor at the least -- a member's two -- and the
    // platform's capabilities.
    assert_eq!(report_line(said, "Processors"), processors);
    let capabilities = report_line(said, "Capabilities");
    for floor in ["x86-64-v3", "TPM 2.0", "UEFI", "Secure Boot"] {
        assert!(capabilities.contains(floor), "{capabilities}");
    }
    // `18706 paths, 246 MB (245833728 bytes)`
    let root = bytes_in(&report_line(said, "Root filesystem"));
    assert!(
        root > image.len() as u64,
        "the root filesystem is in its slot, not in the UKI: {root} beside {}",
        image.len()
    );
}

/// The root laid from Debian's packages before anything else was installed
/// (Q-375): the first step of the plan, and every package the image holds
/// recorded with the SHA-256 the index names and its address in the archive
/// -- or, for one atomos built, the SHA-256 of its file and the source it
/// was built from (Q-084) -- as many as the report says.
fn the_root_was_laid_first(manifest: &atomos_json::Value, said: &str) {
    let packages = manifest["packages"].as_array().expect("a list of packages");
    let steps = manifest["steps"].as_array().expect("a list of steps");
    assert_eq!(
        steps
            .first()
            .map(|step| (&step["module"], &step["summary"])),
        Some((
            &atomos_json::json!("apt"),
            &atomos_json::json!(
                "Lay the root filesystem: Debian's essential and required packages"
            )
        )),
        "the root comes first: {steps:?}"
    );
    assert!(
        packages.iter().all(|package| package["sha256"].is_string()
            && (package["path"].is_string() != package["built_from"].is_string())),
        "every package by the file the index names, or atomos built: {packages:?}"
    );
    assert!(
        report_line(said, "Packages").starts_with(&format!(
            "{} installed by dpkg, the root's among them",
            packages.len()
        )),
        "{}",
        report_line(said, "Packages")
    );
}

/// Each package with the checksum of its `.deb`, as the archive's signed
/// index names it, or as the step that built it noted it (Q-084) -- every
/// one, or the build said which not: a package the archive no longer has at
/// all, which no upgrade brings up to it.
fn every_package_checksummed_or_said(packages: &[atomos_json::Value], said: &str) {
    let mut unnamed = Vec::new();
    for package in packages {
        let sha256 = package["sha256"].as_str().unwrap_or_default();
        let from_the_archive = package["path"].as_str().is_some_and(|path| {
            std::path::Path::new(path)
                .extension()
                .is_some_and(|ending| ending == "deb")
        });
        let built = package["built_from"]
            .as_str()
            .is_some_and(|source| source.starts_with("https://"));
        let checksummed = sha256.len() == 64 && (from_the_archive || built);
        if !checksummed {
            assert!(
                package["sha256"].is_null() && package["path"].is_null(),
                "a checksum or an address that is none: {package}"
            );
            unnamed.push(package["name"].as_str().unwrap_or_default().to_owned());
        }
    }
    if !unnamed.is_empty() {
        // As said, a long line wrapped: its words, one space apart.
        let flowed = said.split_ascii_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            flowed.contains(&format!(
                "warning[packages-without-checksum]: {} installed package(s) are not in the \
                 archive's current indexes",
                unnamed.len()
            )),
            "{unnamed:?} recorded without a checksum, and the build did not say so:\n{said}"
        );
        if unnamed.len() <= 10 {
            for name in &unnamed {
                assert!(flowed.contains(name.as_str()), "{name} is said");
            }
        }
    }
}

/// The record keeps how long each step took (roadmap M15.49): every line
/// the build `said` before the record's own, in order, by its name and with
/// the time its line said -- the plan's `steps` among them by their module,
/// each run or from the cache as its row says.
fn each_step_took_what_its_line_said(
    manifest: &atomos_json::Value,
    steps: &[atomos_json::Value],
    said: &str,
) {
    let durations = manifest["durations"].as_array().expect("a list of times");
    // Each line of a step that ended: its name, and its time last.
    let lines: Vec<(String, String)> = said
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("\u{2713} ["))
        .filter_map(|line| line.split_once("] "))
        .map(|(_, line)| {
            // `cached`, `4.8 s` or `3 min 07 s`, as atomos_output::duration
            // writes it.
            let words: Vec<&str> = line.split_whitespace().collect();
            let length = match words.as_slice() {
                [.., "cached"] => 1,
                [.., "min", _, "s"] => 4,
                _ => 2,
            };
            let time = words[words.len() - length..].join(" ");
            let name = words[..words.len() - length].join(" ");
            (name, time)
        })
        .take_while(|(name, _)| !name.starts_with("Write build record"))
        .collect();
    assert_eq!(
        durations.len(),
        lines.len(),
        "a time for every line before the record's:\n{durations:#?}\n{said}"
    );
    for (timing, (name, time)) in durations.iter().zip(&lines) {
        assert_eq!(timing["step"], *name, "in the route's order");
        let microseconds = timing["microseconds"].as_u64().expect("a time");
        if time == "cached" {
            assert_eq!(timing["outcome"], "cached", "{name}");
            continue;
        }
        assert_eq!(timing["outcome"], "ran", "{name}");
        // The line said the same duration, measured once; the record holds
        // it to the microsecond, which may round its tenth up.
        assert!(
            [microseconds, microseconds + 1]
                .map(|micros| atomos_output::duration(std::time::Duration::from_micros(micros)))
                .contains(time),
            "{name}: {microseconds} microseconds, its line said {time}"
        );
    }
    // What each of the engine's stages spent besides its time, where it
    // ran: the processor time of the build's process at least -- carried
    // from the engine's watch to the place on the route it says -- and no
    // such figure on a step of the command's own, before the engine's
    // first stage or after its last.
    //
    // The engine's stages lie together: from its first fetch to its last
    // that writes (`output`, the unified kernel image's) -- the command's
    // own that writes, moving the outputs into place, comes after the
    // record's line, which the times end before.
    let of = |phases: &'static [&'static str]| {
        move |timing: &atomos_json::Value| phases.contains(&timing["phase"].as_str().unwrap_or(""))
    };
    let first = durations
        .iter()
        .position(of(&["fetch"]))
        .expect("the engine's stages");
    let last = durations
        .iter()
        .rposition(of(&["fetch", "step", "assemble", "pack", "boot", "output"]))
        .expect("the engine's stages");
    for (place, timing) in durations.iter().enumerate() {
        let name = &timing["step"];
        let spent = &timing["spent"];
        if !(first..=last).contains(&place) {
            assert!(spent.is_null(), "{name}, the command's own, spent {spent}");
        } else if timing["outcome"] == "ran" {
            for figure in [
                "user_microseconds",
                "system_microseconds",
                "programs_microseconds",
            ] {
                assert!(
                    spent[figure].is_u64(),
                    "{name} ran, and spent {spent}: no {figure}"
                );
            }
        }
    }
    let planned: Vec<_> = durations
        .iter()
        .filter(|timing| timing["phase"] == "step")
        .map(|timing| (&timing["step"], &timing["module"], &timing["outcome"]))
        .collect();
    let (ran, cached) = (atomos_json::json!("ran"), atomos_json::json!("cached"));
    assert_eq!(
        planned,
        steps
            .iter()
            .map(|step| (
                &step["summary"],
                &step["module"],
                if step["from_cache"] == true {
                    &cached
                } else {
                    &ran
                }
            ))
            .collect::<Vec<_>>(),
        "each step of the plan, by its module, run or from the cache"
    );
    one_clock(manifest, durations, steps);
}

/// One clock, one measurement (REQ-BUILD-17, roadmap M15.136): every step
/// of the plan has exactly one time in `durations`, under the key its row
/// in `steps` carries, its outcome the row's -- `cached` where its result
/// came from the cache, which has no `cost` -- and no field but
/// `durations` carries a time on the clock. A step's `cost` and its
/// stage's `spent` are each measured at one place -- the sandbox's reap and
/// the engine's watch -- and the steps' programs are held within their
/// stages', each and all together (the coordinator's ruling of
/// 2026-12-29).
fn one_clock(
    manifest: &atomos_json::Value,
    durations: &[atomos_json::Value],
    steps: &[atomos_json::Value],
) {
    // What the steps that ran spent of the processor in their programs,
    // and what their stages counted of the build's programs.
    let mut ran = (0_u64, 0_u64);
    for step in steps {
        let key = &step["key"];
        let under: Vec<&atomos_json::Value> = durations
            .iter()
            .filter(|timing| timing["key"] == *key)
            .collect();
        let [timing] = under.as_slice() else {
            panic!("one time under the key {key}: {under:#?}");
        };
        let cached = step["from_cache"] == atomos_json::json!(true);
        assert_eq!(
            timing["outcome"],
            if cached { "cached" } else { "ran" },
            "{key}"
        );
        assert_eq!(
            (&timing["step"], &timing["module"]),
            (&step["summary"], &step["module"]),
            "{key}"
        );
        assert_eq!(step.get("cost").is_none(), cached, "{step}");
        // The step's programs, as the sandbox reaped them (`cost`), are
        // work its stage had done for it: within what the stage's watch
        // counted of the build's programs (`spent`), less what /proc's
        // hundredths drop of each count read -- two ticks a reading, at
        // each end of the stage.
        if let (Some(programs), Some(stage)) = (
            step["cost"]["processor_microseconds"].as_u64(),
            timing["spent"]["programs_microseconds"].as_u64(),
        ) {
            ran.0 += programs;
            ran.1 += stage;
            assert!(
                programs <= stage + TICKS_A_STAGE,
                "{key}: its programs {programs} us, its stage's {stage} us"
            );
        }
    }
    // And the steps together within their stages together.
    let steps_counted = steps
        .iter()
        .filter(|step| step["cost"]["processor_microseconds"].is_u64())
        .fold(0_u64, |counted, _| counted + 1);
    assert!(
        ran.0 <= ran.1 + TICKS_A_STAGE * steps_counted,
        "the steps' programs {} us, their stages' {} us",
        ran.0,
        ran.1
    );
    assert_eq!(
        durations
            .iter()
            .filter(|timing| timing.get("key").is_some())
            .count(),
        steps.len(),
        "a key only on a step of the plan's time"
    );
    let mut fields = Vec::new();
    clocked(manifest, "", &mut fields);
    assert_eq!(
        fields,
        Vec::<String>::new(),
        "a time on the clock outside `durations`"
    );
}

/// What `/proc`'s counts in hundredths of a second may drop of a stage's
/// programs, in microseconds: two ticks at each of its two readings.
const TICKS_A_STAGE: u64 = 40_000;

/// The fields below `value`, at `path`, that carry a time on the clock --
/// microseconds, seconds or an elapsed time, but a processor's -- outside
/// the record's `durations`.
fn clocked(value: &atomos_json::Value, path: &str, fields: &mut Vec<String>) {
    match value {
        atomos_json::Value::Object(object) => {
            for (name, inner) in object {
                let at = format!("{path}/{name}");
                if at == "/durations" {
                    continue;
                }
                let timed = ["microseconds", "seconds", "elapsed"]
                    .iter()
                    .any(|word| name.contains(word));
                if timed && !name.starts_with("processor") {
                    fields.push(at.clone());
                }
                clocked(inner, &at, fields);
            }
        }
        atomos_json::Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                clocked(item, &format!("{path}/{index}"), fields);
            }
        }
        _ => {}
    }
}

/// The report of the findings (`--report sarif=`, roadmap M4.106) a
/// build of the machine whose file is `source` wrote at `report`, which went
/// through: a run that ended as asked, its category the command's and the
/// machine's, and every finding the build's `record` keeps a result of its
/// entry at a line of the machine's file or its project's (decision 0281,
/// R9). Answers its results.
pub(crate) fn the_findings_report_holds_what_the_record_keeps(
    report: &Path,
    record: &str,
    source: &Path,
) -> Vec<atomos_json::Value> {
    let log: atomos_json::Value = atomos_json::from_slice(
        &std::fs::read(report).expect("the report of the findings is written"),
    )
    .expect("the report is JSON");
    let run = &log["runs"][0];
    assert_eq!(log["version"], "2.1.0", "{log}");
    assert_eq!(run["invocations"][0]["executionSuccessful"], true, "{log}");
    assert!(
        run["automationDetails"]["id"]
            .as_str()
            .is_some_and(|id| id.starts_with("atomos build/") && id.len() > "atomos build/".len()),
        "the category names the machine built: {log}"
    );
    let results = run["results"]
        .as_array()
        .expect("a list of results: the build judged its machine")
        .clone();
    let files: Vec<String> = [
        source.file_name(),
        Some(std::ffi::OsStr::new(atomos_config::project::FILE)),
    ]
    .into_iter()
    .flatten()
    .map(|name| format!("/{}", name.to_string_lossy()))
    .collect();
    for result in &results {
        let location = &result["locations"][0]["physicalLocation"];
        assert!(
            location["artifactLocation"]["uri"]
                .as_str()
                .is_some_and(|uri| files.iter().any(|file| uri.ends_with(file.as_str()))),
            "at the machine's file or its project's: {result}"
        );
        assert!(
            location["region"]["startLine"]
                .as_u64()
                .is_some_and(|line| line >= 1),
            "at a line: {result}"
        );
    }
    let manifest: atomos_json::Value = atomos_json::from_str(record).expect("the record is JSON");
    for kept in manifest["warnings"].as_array().into_iter().flatten() {
        assert!(
            results.iter().any(|result| result["ruleId"] == kept["id"]),
            "{} is kept by the record and written in the report: {log}",
            kept["id"]
        );
    }
    results
}

/// The record a build writes beside the image (§13) is about that image and
/// what is in it, rather than about some build: every step of its plan
/// run, but where its cache names the run's share of steps (`shared`,
/// D-20261229-1656), which serves what another test of the run ran.
pub(crate) fn the_record_is_of_this_build(record: &str, said: &str, shared: bool) {
    let manifest: atomos_json::Value = atomos_json::from_str(record).expect("the record is JSON");
    assert!(
        manifest.get("manifest").is_none(),
        "a record carries no version (§13a)"
    );
    assert_eq!(
        manifest["image"]["bytes"],
        bytes_in(&report_line(said, "Boot image")),
        "the UKI, which every file carries"
    );
    assert_eq!(
        manifest["release"],
        report_line(said, "Debian")
            .split(',')
            .next()
            .unwrap_or_default(),
        "the one Debian, as the report names it"
    );
    assert!(manifest.get("base").is_none(), "no base image (Q-375)");

    let steps = manifest["steps"].as_array().expect("a list of steps");
    let served = steps
        .iter()
        .filter(|step| step["from_cache"] == true)
        .count();
    assert_eq!(
        report_line(said, "Steps"),
        format!("{} run, {served} from the cache", steps.len() - served),
        "every step of the plan, once, each one run or from the cache"
    );
    assert!(
        shared || served == 0,
        "a build into a cache of its own keeps nothing before it, so each step ran; only the \
         run's share serves one (D-20261229-1656)"
    );
    each_step_took_what_its_line_said(&manifest, steps, said);
    let packages = manifest["packages"].as_array().expect("a list of packages");
    for package in ["base-files", "systemd", "linux-image-amd64"] {
        assert!(
            packages
                .iter()
                .any(|installed| installed["name"] == package),
            "{package} is installed, so it is recorded"
        );
    }
    the_root_was_laid_first(&manifest, said);
    every_package_checksummed_or_said(packages, said);
    // Nothing held but what the configuration acknowledges with its reason
    // -- a build stops at any other (decision 0154) -- and beside it what
    // is about the run or information, never acknowledged: the archive's
    // packages without a checksum; and what is said without holding the
    // build, as `unbuilt-tpm-staging` is where a passphrase or the
    // hypervisor opens the vault (the coordinator's ruling of 2026-12-28).
    // The record keeps each by its identifier in the catalogue, and what it
    // said (decision 0042).
    let warnings = manifest["warnings"].as_array().expect("a list of warnings");
    assert!(
        warnings.iter().all(|warning| {
            let acknowledged = warning["acknowledged"]
                .as_str()
                .is_some_and(|because| !because.is_empty());
            let unheld = warning["id"]
                .as_str()
                .and_then(atomos_config::warnings::entry)
                .is_some_and(|entry| entry.kind != atomos_catalogue::Kind::Held)
                || warning["said_alone"] == true;
            acknowledged || unheld
        }),
        "{warnings:?}"
    );
}
