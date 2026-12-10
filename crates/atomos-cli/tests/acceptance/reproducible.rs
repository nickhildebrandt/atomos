// SPDX-License-Identifier: Apache-2.0

//! The same configuration built twice, and built again from its cache:
//! the same bytes, every account made on the archive's day.

use std::path::Path;
use std::time::{Duration, Instant};

use super::building::{CONFIGURATION, atomos_build, output};
use super::record::report_line;

/// What the packages' scripts date is the archive's moment, never the day
/// of the build (Q-277): every account `useradd` or `systemd-sysusers` made
/// says in `/etc/shadow` that it was made on the day of the archive's
/// moment, which the record names -- so that two builds of one state a day
/// apart are one image without waiting for midnight to show it. The base
/// image's own accounts, `root`'s day, are as the base image made them.
pub(crate) fn every_account_was_made_on_the_archive_s_day(at: &Path, uki: &[u8]) {
    let epoch = record_of(at)["archive"]["epoch"]
        .as_u64()
        .expect("the record names the moment the build stamped");
    let day = (epoch / 86_400).to_string();
    let initrd = atomos_image::uki::carried(uki, atomos_image::uki::Section::Initrd)
        .expect("the UKI's initrd");
    let root = in_the_cpio(initrd, "rootfs.squashfs").expect("the root filesystem in it");
    let file = at.join("rootfs.squashfs");
    std::fs::write(&file, root).expect("written beside the image");
    let out = std::process::Command::new("/usr/bin/unsquashfs")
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
        .expect("root, which the base image made");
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

/// The file named `name` in a newc cpio archive, as the kernel reads one.
fn in_the_cpio<'a>(archive: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let mut at = 0;
    while archive.get(at..at + 6)? == b"070701" {
        // Thirteen fields of eight hexadecimal digits after the magic: the
        // seventh the file's size, the twelfth its name's, its NUL with it.
        let field = |index: usize| {
            let start = at + 6 + 8 * index;
            usize::from_str_radix(
                std::str::from_utf8(archive.get(start..start + 8)?).ok()?,
                16,
            )
            .ok()
        };
        let (size, named) = (field(6)?, field(11)?);
        let data = (at + 110 + named + 3) & !3;
        if archive.get(at + 110..at + 110 + named - 1)? == name.as_bytes() {
            return archive.get(data..data + size);
        }
        at = (data + size + 3) & !3;
    }
    None
}

/// How long a build may take whose every step is in its cache (round 16): the
/// flagship's took 1.4 s here, and one step run again takes longer than this.
const AGAIN_WITHIN: Duration = Duration::from_mins(1);

/// What the build at `at` recorded, read as JSON.
pub(crate) fn record_of(at: &Path) -> serde_json::Value {
    serde_json::from_str(
        &std::fs::read_to_string(at.join("image.manifest.json")).expect("a record"),
    )
    .expect("the record is JSON")
}

/// The state of the archive a record says its build installed from.
pub(crate) fn archive_state(record: &serde_json::Value) -> &serde_json::Value {
    &record["archive"]["state"]
}

/// The flagship built once more where it was just built, as a person builds
/// again (round 16): every step from the cache, within [`AGAIN_WITHIN`], into
/// the image it was the first time -- a cache that serves a wrong layer makes
/// another.
///
/// Every step from the first one that installs is kept under the archive's
/// state as well as its key (Q-079), so a publication of Debian's between the
/// two builds runs those steps again, rightly, into an image that may differ.
/// That build is then the one built again; a second publication within the
/// few minutes this takes is not the archive's ordinary pace but a fault.
pub(crate) fn the_same_build_again_is_its_cache_s(at: &Path, built: &[u8]) {
    let mut before = record_of(at);
    let mut built = built.to_vec();
    for _ in 0..2 {
        let started = Instant::now();
        let out = atomos_build(at, CONFIGURATION, None)
            .output()
            .expect("atomos runs");
        let took = started.elapsed();
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "the build again failed:\n{said}");
        let record = record_of(at);
        let steps = record["steps"].as_array().expect("a list of steps");
        // The file [`built`] read: a virtual machine's qcow2, where the record
        // names it first, and the UKI otherwise.
        let first = record["outputs"]
            .get(0)
            .and_then(|written| written["format"].as_str())
            .filter(|format| *format == "qcow2")
            .unwrap_or("efi");
        let image =
            std::fs::read(output(at, first)).expect("the image is where it was asked to be");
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
            "a build from its cache took {took:?}, over {AGAIN_WITHIN:?}:\n{said}"
        );
        assert!(
            image == built,
            "the build from the cache made another image"
        );
        return;
    }
    panic!("Debian's archive moved twice while the flagship was built again");
}
