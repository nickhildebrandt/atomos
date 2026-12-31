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

/// The record of the build at `at`, without [`WHEN_IT_RAN`], [`HOW_LONG`],
/// each step's [`HOW_IT_RAN`] and the digest of its bill of materials, which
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

/// The files of the image a build writes, by the ending of each beside its
/// output's name: the UKI, the system, the system's verity tree and the
/// loader -- not its record and its bill of materials, which say when it
/// was built and which [`what_was_built`] and [`what_was_listed`] compare
/// field by field, nor a machine's disk the installer wrote from them.
const OF_THE_IMAGE: [&str; 4] = ["efi", "root.raw", "root-verity.raw", "loader.efi"];

/// What the builds at `first` and `second` wrote, compared file by file by
/// the comparer `release compare` holds two releases' files to
/// ([`atomos_diff::first_unlike`], decision 0387 as amended 2026-12-29):
/// every file of the image ([`OF_THE_IMAGE`]), and, where the system's
/// file differs, every file the system holds, by its listing and its
/// bytes ([`the_file_to_name`]). A difference fails, naming the file -- and
/// one of the system the step of the second build that wrote it last and
/// the key its result is kept under in that build's cache
/// ([`atomos_engine::store::Cache::touched`]), or that no step did.
pub(crate) fn the_same_file_by_file(first: &Path, second: &Path) {
    let (one, other) = (image_files_in(first), image_files_in(second));
    let Some(unlike) = the_file_to_name(&one, &other) else {
        return;
    };
    let name = unlike.name();
    assert!(
        name == SYSTEM && matches!(unlike, atomos_diff::Unlike::Differs { .. }),
        "the two builds differ in {name}: {}",
        as_said(&unlike, "the image's file")
    );
    let (one, other) = (system_of(first), system_of(second));
    let Some(unlike) = atomos_diff::first_unlike(&one, &other) else {
        panic!(
            "the two builds' {SYSTEM} differ, and every file of it is alike in its listing and \
             its bytes: they differ in what no listing shows -- an extended attribute, or the \
             file system's own layout"
        );
    };
    let path = unlike.name();
    panic!(
        "the two builds differ in {path} of the system: {}; {}",
        as_said(&unlike, "the system's file"),
        the_step_that_wrote(second, path)
    );
}

/// The system's file of a build, among [`image_files_in`].
const SYSTEM: &str = "image.root.raw";

/// Which of two builds' image files, `one` and `other` by name and digest,
/// a difference is named by: the system wherever it differs -- its verity
/// tree, and the UKI that holds its root hash, differ with it, and both come
/// before it by name (`-` before `.`, `e` before `r`), so the first that
/// differs would never be the file a step wrote -- and otherwise the first
/// file that differs. None where they are alike.
fn the_file_to_name<'a>(
    one: &'a std::collections::BTreeMap<String, String>,
    other: &'a std::collections::BTreeMap<String, String>,
) -> Option<atomos_diff::Unlike<'a, String, String>> {
    match (one.get_key_value(SYSTEM), other.get_key_value(SYSTEM)) {
        (Some((name, first)), Some((_, second))) if first != second => {
            Some(atomos_diff::Unlike::Differs {
                name,
                first,
                second,
            })
        }
        _ => atomos_diff::first_unlike(one, other),
    }
}

/// The files of the image the build at `at` wrote ([`OF_THE_IMAGE`]), each
/// by its name and its SHA-256, read as it streams: every one of them is
/// there.
fn image_files_in(at: &Path) -> std::collections::BTreeMap<String, String> {
    OF_THE_IMAGE
        .iter()
        .map(|ending| {
            let file = output(at, ending);
            let name = file
                .file_name()
                .expect("a file's name")
                .to_string_lossy()
                .into_owned();
            (name, sha256_streamed(&file))
        })
        .collect()
}

/// The SHA-256 of `file`, read as it streams: a system is a file of
/// hundreds of megabytes.
fn sha256_streamed(file: &Path) -> String {
    let said = |error: std::io::Error| -> String {
        format!("{}: {}", file.display(), atomos_error::said(&error))
    };
    let mut read = std::fs::File::open(file).unwrap_or_else(|error| panic!("{}", said(error)));
    atomos_engine::manifest::digest_of(&mut read).unwrap_or_else(|error| panic!("{}", said(error)))
}

/// Every file of the system the build at `at` wrote, by its path from the
/// root: what `unsquashfs -lln` says of it -- its kind and mode, owner,
/// size, time and a link's target -- and a file's SHA-256, read from the
/// system unpacked beside the build.
fn system_of(at: &Path) -> std::collections::BTreeMap<String, String> {
    let system = output(at, "root.raw");
    let unpacked = at.join("system-unpacked");
    let listed = atomos_testkit::run::command("/usr/bin/unsquashfs")
        .args(["-lln", "-d", "@root"])
        .arg(&system)
        .output()
        .expect("unsquashfs runs");
    assert!(
        listed.status.success(),
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let out = atomos_testkit::run::command("/usr/bin/unsquashfs")
        .args(["-no-xattrs", "-quiet", "-d"])
        .arg(&unpacked)
        .arg(&system)
        .output()
        .expect("unsquashfs runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut files = std::collections::BTreeMap::new();
    for line in String::from_utf8_lossy(&listed.stdout).lines() {
        let Some((said, rest)) = line.split_once(" @root") else {
            continue;
        };
        let path = rest.split_once(" -> ").map_or(rest, |(path, _)| path);
        let path = if path.is_empty() { "/" } else { path };
        let mut value = format!("{said}{}", &rest[path.len().min(rest.len())..]);
        if said.starts_with('-') {
            value.push(' ');
            value.push_str(&sha256_streamed(
                &unpacked.join(path.trim_start_matches('/')),
            ));
        }
        files.insert(path.to_owned(), value);
    }
    files
}

/// A difference of two builds' files as a person reads it: what each
/// holds of a file both have, or which build alone has it.
fn as_said(unlike: &atomos_diff::Unlike<'_, String, String>, what: &str) -> String {
    match unlike {
        atomos_diff::Unlike::Differs { first, second, .. } => {
            format!("{what} is {first} in the first build and {second} in the second")
        }
        atomos_diff::Unlike::Alone { value, side, .. } => {
            let side = match side {
                atomos_diff::Side::First => "first",
                atomos_diff::Side::Second => "second",
            };
            format!("only the {side} build has it, {value}")
        }
    }
}

/// Which step of the build at `at` wrote `path` of its system last: the
/// last of its record's steps whose result, kept in the build's cache under
/// the key the record names (`stored`), touched the path -- by its place,
/// its module and summary, and that key.
fn the_step_that_wrote(at: &Path, path: &str) -> String {
    let record = record_of(at);
    let steps = record["steps"].as_array().expect("a list of steps");
    let cache = match atomos_engine::store::Cache::at(at.join("cache")) {
        Ok(cache) => cache,
        Err(error) => {
            return format!(
                "which step wrote it is not known: the second build's cache could not be \
                 opened: {}",
                atomos_error::said(&error)
            );
        }
    };
    let total = steps.len();
    for (index, step) in steps.iter().enumerate().rev() {
        let Some(stored) = step["stored"].as_str() else {
            continue;
        };
        if cache
            .touched(stored)
            .is_some_and(|touched| touched.contains(path))
        {
            return format!(
                "step {} of {total} of the second build wrote it last, {} ({}), its result \
                 kept under the key {stored}",
                index + 1,
                step["summary"],
                step["module"]
            );
        }
    }
    format!(
        "no step of the second build's {total} kept in its cache touched it: the build \
         laid it after its steps, or a step whose result was kept nowhere wrote it"
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{SYSTEM, the_file_to_name};

    /// Two builds' image files, `differing` of them with another digest in
    /// the second.
    fn image_files(differing: &[&str]) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
        let names = [
            "image.efi",
            "image.loader.efi",
            "image.root-verity.raw",
            SYSTEM,
        ];
        let one: BTreeMap<String, String> = names
            .iter()
            .map(|name| ((*name).to_owned(), "a".repeat(64)))
            .collect();
        let mut other = one.clone();
        for name in differing {
            other.insert((*name).to_owned(), "b".repeat(64));
        }
        (one, other)
    }

    /// Verifies: REQ-CI-337. Technique: equivalence partitions -- the
    /// system differing with its verity tree and UKI, the system alike and
    /// another file differing, nothing differing. Oracle: the comparison's
    /// documentation: a difference of the system is the one opened, so
    /// that the file, its step and its store key are named.
    #[test]
    fn a_system_that_differs_is_named_before_the_files_that_hold_its_hash() {
        let (one, other) = image_files(&["image.efi", "image.root-verity.raw", SYSTEM]);
        let named = the_file_to_name(&one, &other).expect("a difference");
        assert_eq!(named.name(), SYSTEM);
        assert!(matches!(named, atomos_diff::Unlike::Differs { .. }));
        let (one, other) = image_files(&["image.loader.efi"]);
        let named = the_file_to_name(&one, &other).expect("a difference");
        assert_eq!(named.name(), "image.loader.efi");
        let (one, other) = image_files(&[]);
        assert!(the_file_to_name(&one, &other).is_none());
    }
}
