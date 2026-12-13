// SPDX-License-Identifier: Apache-2.0

//! The build's record held to what the build wrote: every file the record
//! names, the SBOM, what the build said it built, and the rescue shell.

use std::path::Path;
use std::process::Command;

use super::building::output;

/// Every file the build wrote is the one its record names, by size and by
/// hash -- the raw disk's holes included, which is what `sha256sum` reads --
/// and the report names it (Q-085): each format the configuration names, and
/// the system for a slot and its verity partition (decision 0061).
pub(crate) fn every_file_is_the_one_the_record_names(record: &str, at: &Path, said: &str) {
    let manifest: serde_json::Value = serde_json::from_str(record).expect("the record is JSON");
    let outputs = manifest["outputs"].as_array().expect("a list of files");
    assert!(!outputs.is_empty(), "a build writes something");
    for written in outputs {
        let format = written["format"].as_str().expect("a format");
        let (ending, label) = named_for(format);
        let file = output(at, ending);
        let digest = sha256_of(&file);
        assert_eq!(
            written["sha256"], digest,
            "{format}: the file is the one recorded"
        );
        let bytes = std::fs::metadata(&file).expect("there").len();
        assert_eq!(written["bytes"], bytes, "{format}");
        let row = report_line(said, label);
        assert!(
            row.contains(&format!("({bytes} bytes)")) && row.ends_with(&file.display().to_string()),
            "{format}: the report names the file and its size: {row}"
        );
    }
}

/// The ending of the file the record's entry of `format` is about, and the
/// label of its row in the report: the system for a slot is
/// `<name>.root.raw`, its verity partition `<name>.root-verity.raw`, and the
/// report calls them the system and its verity (decision 0061).
fn named_for(format: &str) -> (&str, &str) {
    match format {
        "uki" => ("efi", format),
        "raw" => ("img", format),
        "root" => ("root.raw", "system"),
        "root-verity" => ("root-verity.raw", "verity"),
        "loader" => ("loader.efi", "loader"),
        other => (other, other),
    }
}

/// The SHA-256 of a file, as `sha256sum` says; a file that is not there is
/// said, never an empty digest.
fn sha256_of(file: &Path) -> String {
    let out = Command::new("sha256sum")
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

/// The rescue shell the initramfs carries is a program that runs (Q-094):
/// taken out of the image the way the init finds it, and asked to do sums.
pub(crate) fn the_rescue_shell_runs(image: &[u8], at: &Path) {
    // The archive is uncompressed: a newc header, the name, then the file.
    let named = b"bin/busybox\0";
    let name_at = image
        .windows(named.len())
        .position(|window| window == named)
        .expect("the initramfs carries a shell at /bin/busybox");
    let header = &image[name_at - 110..name_at];
    assert_eq!(
        &header[..6],
        b"070701",
        "a newc header in front of the name"
    );
    let size = usize::from_str_radix(std::str::from_utf8(&header[54..62]).expect("hex"), 16)
        .expect("a size");
    let data_at = (name_at + named.len()).div_ceil(4) * 4;
    let shell = at.join("busybox");
    std::fs::write(&shell, &image[data_at..data_at + size]).expect("written");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o755))
            .expect("made runnable");
    }
    let out = Command::new(&shell)
        .args(["sh", "-c", "echo $((6 * 7))"])
        .output()
        .expect("the shell runs");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "42",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The bill of materials says what the record says (Q-084): the image by its
/// digest, and every package, each with the checksum the record has for it.
pub(crate) fn the_sbom_is_the_records(sbom: &str, record: &str) {
    let sbom: serde_json::Value = serde_json::from_str(sbom).expect("the SBOM is JSON");
    let record: serde_json::Value = serde_json::from_str(record).expect("the record is JSON");
    assert_eq!(sbom["bomFormat"], "CycloneDX");
    assert_eq!(sbom["specVersion"], atomos_engine::sbom::SPEC_VERSION);
    let packages = sbom["components"].as_array().expect("components");
    let recorded: Vec<&serde_json::Value> = record["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .chain(record["initramfs"].as_array().expect("the initramfs's"))
        .collect();
    let disks = record["outputs"]
        .as_array()
        .expect("a list of files")
        .iter()
        .filter(|output| output["format"] != "uki")
        .count();
    assert_eq!(
        packages.len(),
        recorded.len() + disks,
        "every disk the image is written in, and every package"
    );
    assert_eq!(
        sbom["metadata"]["component"]["hashes"][0]["content"],
        record["image"]["sha256"]
    );
    for package in recorded {
        let listed = packages
            .iter()
            .find(|listed| {
                listed["name"] == package["name"] && listed["version"] == package["version"]
            })
            .unwrap_or_else(|| panic!("{} is in the record and not the SBOM", package["name"]));
        assert_eq!(
            listed["hashes"][0]["content"], package["sha256"],
            "{}",
            package["name"]
        );
    }
}

/// The value after a label in the summary a build ends with.
pub(crate) fn report_line<'a>(said: &'a str, label: &str) -> &'a str {
    // `│ Boot image       201.7 MiB (211534336 bytes)      │`
    said.lines()
        .find_map(|line| {
            let row = line
                .strip_prefix("\u{2502} ")?
                .strip_suffix("\u{2502}")?
                .trim_end();
            let rest = row.strip_prefix(label)?;
            rest.starts_with("  ").then(|| rest.trim())
        })
        .unwrap_or_else(|| panic!("the build reports no {label}:\n{said}"))
}

/// The exact size a summary gives in parentheses: `201.7 MiB (211534336 bytes)`.
fn bytes_in(value: &str) -> u64 {
    value
        .rsplit_once('(')
        .and_then(|(_, inside)| inside.strip_suffix(" bytes)"))
        .and_then(|bytes| bytes.parse().ok())
        .unwrap_or_else(|| panic!("no size in bytes in {value:?}"))
}

/// What the report says about the file is the file.
pub(crate) fn the_build_said_what_it_built(said: &str, image: &[u8]) {
    assert_eq!(
        bytes_in(report_line(said, "Boot image")),
        image.len() as u64,
        "the size a person is told is the file they get"
    );
    // Whether the system is in its slot (decision 0061), which the command
    // line names by its root hash, or travels inside the UKI, as a machine
    // booted over the network has it (Q-404).
    let cmdline = String::from_utf8_lossy(
        atomos_image::uki::carried(image, atomos_image::uki::Section::Cmdline)
            .expect("a command line"),
    )
    .into_owned();
    let in_its_slot = cmdline
        .split_ascii_whitespace()
        .any(|word| word.starts_with("roothash="));
    // The memory it needs (Q-289): in its slot, the image three times and a
    // gibibyte; carried, 3.5 GiB and the image twice (measurement 0089) --
    // in quarters of a gibibyte, what this very test boots it in.
    let needed = if in_its_slot {
        image.len() as u64 * 3 + (1 << 30)
    } else {
        image.len() as u64 * 2 + (7 << 29)
    };
    let mebibytes = needed.div_ceil(256 << 20) * 256;
    assert!(
        report_line(said, "Memory").starts_with(&format!("{mebibytes} MiB to boot and run")),
        "{}",
        report_line(said, "Memory")
    );
    // `18706 paths, 234.4 MiB (245833728 bytes)`
    let root = bytes_in(report_line(said, "Root filesystem"));
    if in_its_slot {
        assert!(
            root > image.len() as u64,
            "the root filesystem is in its slot, not in the UKI: {root} beside {}",
            image.len()
        );
    } else {
        assert!(
            root < image.len() as u64,
            "the root filesystem travels inside it: {root} in {}",
            image.len()
        );
    }
}

/// The root laid from Debian's packages before anything else was installed
/// (Q-375): the first step of the plan, and every package the image holds
/// recorded with the SHA-256 the index names -- as many as the report says.
fn the_root_was_laid_first(manifest: &serde_json::Value, said: &str) {
    let packages = manifest["packages"].as_array().expect("a list of packages");
    let steps = manifest["steps"].as_array().expect("a list of steps");
    assert_eq!(
        steps
            .first()
            .map(|step| (&step["module"], &step["summary"])),
        Some((
            &serde_json::json!("apt"),
            &serde_json::json!("Lay the root filesystem: Debian's essential and required packages")
        )),
        "the root comes first: {steps:?}"
    );
    assert!(
        packages
            .iter()
            .all(|package| package["sha256"].is_string() && package["url"].is_string()),
        "every package by the file the index names: {packages:?}"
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
/// index names it (Q-084) -- every one, or the build said which not: a
/// package the archive no longer has at all, which no upgrade brings up to it.
fn every_package_checksummed_or_said(packages: &[serde_json::Value], said: &str) {
    let mut unnamed = Vec::new();
    for package in packages {
        let sha256 = package["sha256"].as_str().unwrap_or_default();
        let checksummed = sha256.len() == 64
            && package["url"].as_str().is_some_and(|url| {
                std::path::Path::new(url)
                    .extension()
                    .is_some_and(|ending| ending == "deb")
            });
        if !checksummed {
            assert!(
                package["sha256"].is_null() && package["url"].is_null(),
                "a checksum or an address that is none: {package}"
            );
            unnamed.push(package["name"].as_str().unwrap_or_default().to_owned());
        }
    }
    if !unnamed.is_empty() {
        // As said, a long line wrapped: its words, one space apart.
        let flowed = said.split_whitespace().collect::<Vec<_>>().join(" ");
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

/// The record a build writes beside the image (§13) is about that image and
/// what is in it, rather than about some build.
pub(crate) fn the_record_is_of_this_build(record: &str, said: &str) {
    let manifest: serde_json::Value = serde_json::from_str(record).expect("the record is JSON");
    assert!(
        manifest.get("manifest").is_none(),
        "a record carries no version (§13a)"
    );
    assert_eq!(
        manifest["image"]["bytes"],
        bytes_in(report_line(said, "Boot image")),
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
    assert_eq!(
        report_line(said, "Steps"),
        format!("{} run, 0 from the cache", steps.len()),
        "every step of the plan, once, and each one run"
    );
    assert!(
        steps.iter().all(|step| step["from_cache"] == false),
        "nothing was kept, so nothing came from the cache"
    );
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
    // And the rescue shell's package, which no root filesystem installs (Q-094).
    let initramfs = manifest["initramfs"].as_array().expect("the initramfs's");
    assert!(
        initramfs.len() == 1
            && initramfs[0]["name"] == "busybox-static"
            && initramfs[0]["sha256"]
                .as_str()
                .is_some_and(|sha256| sha256.len() == 64),
        "{initramfs:?}"
    );
    // Nothing to warn about but what the configuration declares and nothing
    // builds yet, and what it acknowledges with its reason, which the record
    // keeps as it keeps every warning: by its identifier in the catalogue,
    // and what it said (decision 0042).
    let warnings = manifest["warnings"].as_array().expect("a list of warnings");
    assert!(
        warnings.iter().all(|warning| {
            let unbuilt = warning["id"]
                .as_str()
                .is_some_and(|id| id.starts_with("unbuilt-"))
                && warning["text"]
                    .as_str()
                    .is_some_and(|text| text.contains(" is not built yet: "));
            let acknowledged = warning["acknowledged"]
                .as_str()
                .is_some_and(|because| !because.is_empty());
            // About the build and not the configuration: packages the
            // archive no longer has, said above (Q-084, Q-284).
            let behind = warning["id"] == "packages-without-checksum";
            // A notice warns of nothing and is never acknowledged (Q-398):
            // what the build did on its own, kept beside the warnings -- the
            // prober's openssh-server, whose units no module of its
            // configuration runs, as its daemon starts sshd itself.
            let notice = warning["id"]
                .as_str()
                .and_then(atomos_config::warnings::entry)
                .is_some_and(|entry| entry.category == atomos_config::warnings::Category::Notice);
            unbuilt || acknowledged || behind || notice
        }),
        "{warnings:?}"
    );
}
