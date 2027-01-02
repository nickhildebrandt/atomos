// SPDX-License-Identifier: Apache-2.0

//! The same configuration built twice, and built again from its cache:
//! the same bytes, every account made on the archive's day.

use std::path::Path;
use std::time::{Duration, Instant};

use super::building::{atomos_build_answered, output};
use crate::common::summary::report_line;

/// What the packages' scripts date is the archive's moment, never the day
/// of the build (Q-277): every account `useradd` or `systemd-sysusers` made
/// says in `/etc/shadow` that it was made on the day of the archive's
/// moment, which the record names -- so that two builds of one state a day
/// apart are one image without waiting for midnight to show it. The root's
/// own account, `root`, is dated as the root's scripts dated it.
pub(crate) fn every_account_was_made_on_the_archive_s_day(at: &Path) {
    let epoch = record_of(at)["archive"]["epoch"]
        .as_u64()
        .expect("the record names the moment the build stamped");
    let day = (epoch / 86_400).to_string();
    // The system the build wrote beside the UKI, for its slot (decision
    // 0061): the squashfs the machine mounts.
    let file = output(at, "root.raw");
    let out = atomos_testkit::run::command("/usr/bin/unsquashfs")
        .args(["-cat"])
        .arg(&file)
        .arg("etc/shadow")
        .output()
        .expect("unsquashfs runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let shadow = String::from_utf8(out.stdout).expect("text");
    let dated: Vec<(&str, &str)> = shadow
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            Some((fields.next()?, fields.nth(1)?))
        })
        .filter(|(_, changed)| !changed.is_empty())
        .collect();
    let base = dated
        .iter()
        .find(|(account, _)| *account == "root")
        .map(|(_, changed)| *changed)
        .expect("root, which the root's packages made");
    let made: Vec<_> = dated
        .iter()
        .filter(|(_, changed)| *changed != base)
        .collect();
    if day != base {
        assert!(!made.is_empty(), "accounts the build made:\n{shadow}");
    }
    for (account, changed) in made {
        assert_eq!(
            *changed, day,
            "{account}, against the archive's {epoch}:\n{shadow}"
        );
    }
}

/// How long a build may take whose every step is in its cache (round 16): the
/// flagship's took 1.4 s here, and one step run again takes longer than this.
const AGAIN_WITHIN: Duration = Duration::from_mins(1);

/// What the build at `at` recorded, read as JSON.
pub(crate) fn record_of(at: &Path) -> atomos_json::Value {
    atomos_json::from_str(
        &std::fs::read_to_string(at.join("image.manifest.json")).expect("a record"),
    )
    .expect("the record is JSON")
}

/// What a record may say differently of two builds of one configuration,
/// from the same sources and signed with the same keys, and why: each field
/// says when its build ran, and nothing of what went into it.
///
/// - `built`: the moment the record was written.
/// - `version`: the image's version, the moment its system was packed, to the
///   minute (Q-325) -- named where versions are told apart, never inside the
///   image's bytes, so that two builds which come out the same are one image
///   under the newer name. Taken from the sources instead (the archive's
///   epoch), two configurations built on one state of the archive would share
///   a version, and the second could not update the first.
const WHEN_IT_RAN: [&str; 2] = ["built", "version"];

/// What a record may say differently of two such builds besides: how long
/// each step took, `durations` -- how the build ran on the machine and the
/// day it ran, never what went into it.
const HOW_LONG: &str = "durations";

/// What each step of a record may say differently of two builds of one
/// configuration, and why: how the step ran, and nothing of what went into
/// it.
///
/// - `cost`: what its programs spent of the processor and held of the
///   memory where it ran (roadmap M15.107), which the machine's load
///   decides; a step from the cache has none. Its time is in
///   [`HOW_LONG`].
const HOW_IT_RAN: &str = "cost";

/// What the record of the image's actions may say differently of two such
/// builds, and why: how many blocks the pack's compressor made and was
/// served, and how many index tables were derived and served -- which of
/// them another machine's build, or the same build's at once, had made
/// first decides, and nothing of what went into it.
const HOW_IT_WAS_SERVED: [&str; 2] = ["blocks", "tables"];

/// The record of the build at `at`, without [`WHEN_IT_RAN`], [`HOW_LONG`],
/// [`HOW_IT_WAS_SERVED`], each step's [`HOW_IT_RAN`] and the digest of its
/// bill of materials, which
/// says `built` again: what two builds of one configuration must record
/// alike.
pub(crate) fn what_was_built(at: &Path) -> atomos_json::Value {
    let mut record = record_of(at);
    for field in WHEN_IT_RAN {
        assert!(
            record[field].is_string(),
            "the record names its {field}: {record}"
        );
        record[field] = atomos_json::Value::Null;
    }
    assert!(
        record[HOW_LONG].as_array().is_some_and(|steps| {
            !steps.is_empty() && steps.iter().all(|step| step["microseconds"].is_u64())
        }),
        "the record says how long each step took: {record}"
    );
    record[HOW_LONG] = atomos_json::Value::Null;
    for counted in HOW_IT_WAS_SERVED {
        assert!(
            record["actions"][counted].is_object(),
            "the record counts its {counted}: {record}"
        );
        record["actions"][counted] = atomos_json::Value::Null;
    }
    // The bill of materials' digest: of a document that says `built` again
    // (its `metadata.timestamp`), so that it is when the build ran as well.
    // Held to the bill the build wrote beside its record, whose content but
    // that moment [`what_was_listed`] compares.
    let written = atomos_engine::manifest::digest_of(
        &mut std::fs::File::open(at.join("image.cdx.json")).expect("an SBOM"),
    )
    .expect("the SBOM read");
    let documents = record["documents"]
        .as_array_mut()
        .expect("the record names its documents");
    for document in documents {
        if document["document"] == "bill-of-materials" {
            assert_eq!(
                document["sha256"].as_str(),
                Some(written.as_str()),
                "the record names the bill the build wrote"
            );
            document["sha256"] = atomos_json::Value::Null;
        }
    }
    let steps = record["steps"].as_array_mut().expect("a list of steps");
    for step in steps {
        let ran = step["from_cache"] == atomos_json::json!(false);
        assert_eq!(
            step[HOW_IT_RAN].is_object(),
            ran,
            "each step that ran names its {HOW_IT_RAN}, and no other: {step}"
        );
        step[HOW_IT_RAN] = atomos_json::Value::Null;
    }
    record
}

/// The bill of materials of the build at `at`, without the moment it was
/// written, `metadata.timestamp` -- the record's `built`, said again.
pub(crate) fn what_was_listed(at: &Path) -> atomos_json::Value {
    let mut sbom: atomos_json::Value = atomos_json::from_str(
        &std::fs::read_to_string(at.join("image.cdx.json")).expect("an SBOM"),
    )
    .expect("the SBOM is JSON");
    assert!(
        sbom["metadata"]["timestamp"].is_string(),
        "the SBOM names when it was written"
    );
    sbom["metadata"]["timestamp"] = atomos_json::Value::Null;
    sbom
}

/// The state of the archive a record says its build installed from.
pub(crate) fn archive_state(record: &atomos_json::Value) -> &atomos_json::Value {
    &record["archive"]["state"]
}

/// The flagship, its machine's file `configuration`, built once more where
/// it was just built, as a person builds again (round 16): every step from the cache, within [`AGAIN_WITHIN`], into
/// the image it was the first time -- a cache that serves a wrong layer makes
/// another.
///
/// Every step from the first one that installs is kept under the archive's
/// state as well as its key (Q-079), so a publication of Debian's between the
/// two builds runs those steps again, rightly, into an image that may differ.
/// That build is then the one built again; a second publication within the
/// few minutes this takes is not the archive's ordinary pace but a fault.
pub(crate) fn the_same_build_again_is_its_cache_s(at: &Path, configuration: &str, built: &[u8]) {
    let mut before = record_of(at);
    let mut built = built.to_vec();
    for _ in 0..2 {
        let started = Instant::now();
        let out = atomos_build_answered(at, configuration)
            .output()
            .expect("atomos runs");
        let took = started.elapsed();
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "the build again failed:\n{said}");
        // Built again, an image of the run as the first build was: joined to
        // the others, whether its steps came from the cache or ran again.
        super::concordance::joined_to_its_run(
            at,
            &at.join("keys"),
            &std::fs::read_to_string(at.join("image.manifest.json")).expect("the record"),
        );
        let record = record_of(at);
        let steps = record["steps"].as_array().expect("a list of steps");
        // The UKI, which [`built`] read.
        let image =
            std::fs::read(output(at, "efi")).expect("the image is where it was asked to be");
        if archive_state(&record) != archive_state(&before) {
            // The steps before the first one that installs still came from
            // the cache, and it and every one after it ran.
            let ran = steps
                .iter()
                .skip_while(|step| step["from_cache"] == true)
                .collect::<Vec<_>>();
            assert!(
                !ran.is_empty() && ran.iter().all(|step| step["from_cache"] == false),
                "the archive moved, and the steps past its first install did not all run: \
                 {steps:?}"
            );
            assert_eq!(
                report_line(&said, "Steps"),
                format!(
                    "{} run, {} from the cache",
                    ran.len(),
                    steps.len() - ran.len()
                ),
                "the report says what the record does"
            );
            before = record;
            built = image;
            continue;
        }
        assert_eq!(
            report_line(&said, "Steps"),
            format!("0 run, {} from the cache", steps.len()),
            "every step of the plan, each one from the cache"
        );
        assert!(
            steps.iter().all(|step| step["from_cache"] == true),
            "the record says the same: {steps:?}"
        );
        // The image's caches, its pack and its UKI's assembly found each
        // in the output index under the key the first build made it under
        // (REQ-BUILD-810): none of the cache builders ran, no block was
        // compressed nor served.
        let actions = &record["actions"];
        for action in ["caches", "pack", "assembly"] {
            assert_eq!(
                actions[action]["was"], "found",
                "{action}, in the record: {actions}"
            );
            assert_eq!(
                actions[action]["key"], before["actions"][action]["key"],
                "{action}: the key the first build made it under"
            );
        }
        assert_eq!(actions["blocks"]["compressed"], 0, "{actions}");
        assert_eq!(actions["blocks"]["served"], 0, "{actions}");
        // The system, its verity partition and the UKI, each the bytes the
        // build before wrote, by the SHA-256 the record names.
        for field in ["image", "outputs"] {
            assert_eq!(record[field], before[field], "the record's {field}");
        }
        assert!(
            report_line(&said, "Image").starts_with("0 made, 3 from the cache; "),
            "the report says what the record does:\n{said}"
        );
        assert!(
            took < AGAIN_WITHIN,
            "a build from its cache took {took:?}, over {AGAIN_WITHIN:?}; the load it met: {}\n{said}",
            atomos_testkit::contention::Contention::now()
        );
        assert!(
            image == built,
            "the build from the cache made another image"
        );
        return;
    }
    panic!("Debian's archive moved twice while the flagship was built again");
}
