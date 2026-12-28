// SPDX-License-Identifier: Apache-2.0

//! The units the modules write, read as the engine's audit reads them and
//! as the systemd every image ships loads them: one reading, held to
//! systemd's own over every golden unit (the archreview-r29 addendum to
//! roadmap M3.142).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_engine::audit::{ServiceRead, services_read};
use atomos_modulekit::rootfs::{Entry, Rootfs};

/// Where atomos writes units, below the root.
const WRITTEN: &str = "etc/systemd/system/";

/// Where a package ships its units, below the root.
const SHIPPED: &str = "usr/lib/systemd/system/";

/// One entry of a golden copy (`tests/common`'s `golden_entry`): a file's
/// text, or a link's target.
enum Golden {
    /// A file, with its text.
    File(String),
    /// A link, with its target.
    Link(String),
}

/// The entries of the golden copy `text` below [`WRITTEN`], each by its
/// path without the leading `/`: a file's text without the extended
/// attributes `golden_entry` lists under its header, nor its note of a
/// text without a newline at the end.
fn golden_units(text: &str) -> Vec<(String, Golden)> {
    let mut entries: Vec<(String, Golden)> = Vec::new();
    let mut current: Option<(String, String)> = None;
    let mut attributes = false;
    for line in text.lines() {
        if attributes && line.starts_with("   ") && line.contains(" = ") {
            continue;
        }
        attributes = false;
        if line == "(no newline at the end)" {
            continue;
        }
        if let Some(header) = line.strip_prefix("== /") {
            attributes = true;
            finished(current.take(), &mut entries);
            let (path, what) = header.split_once("  ").unwrap_or((header, ""));
            if !path.starts_with(WRITTEN) {
                continue;
            }
            if let Some(target) = what.strip_prefix("link to ") {
                // The mode and the owner after the target.
                let target = target
                    .rsplit_once(", ")
                    .map_or(target, |(target, _)| target);
                let target = target
                    .rsplit_once(", ")
                    .map_or(target, |(target, _)| target);
                entries.push((path.to_owned(), Golden::Link(target.to_owned())));
            } else if what.starts_with("file,") {
                current = Some((path.to_owned(), String::new()));
            }
        } else if let Some((_, body)) = current.as_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    finished(current, &mut entries);
    entries
}

/// The file `current` holds, its path and text, among `entries`.
fn finished(current: Option<(String, String)>, entries: &mut Vec<(String, Golden)>) {
    if let Some((path, body)) = current {
        entries.push((path, Golden::File(body)));
    }
}

/// The first word of a `Command Line:` as systemd prints it: quoted where
/// it holds a blank, with C escapes inside the quotes.
fn printed_program(line: &str) -> String {
    let line = line.trim_start();
    match line.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next().unwrap_or_default().to_owned(),
        None => line.split(' ').next().unwrap_or_default().to_owned(),
    }
}

/// What systemd says of each unit it loaded, from `systemd --test`'s dump,
/// by its name: a [`ServiceRead`] of systemd's.
fn dumped(dump: &str) -> BTreeMap<String, ServiceRead> {
    let dump = dump.replace('\u{2192}', "->");
    let mut units = BTreeMap::new();
    for block in dump.split("-> Unit ").skip(1) {
        let Some((name, rest)) = block.split_once(":\n") else {
            continue;
        };
        let mut user = None;
        let mut of_the_moment = false;
        let mut programs = Vec::new();
        let mut in_start = false;
        for line in rest.lines() {
            let line = line.trim();
            if let Some(exec) = line.strip_prefix("-> ") {
                in_start = exec == "ExecStart:";
            } else if let Some(name) = line.strip_prefix("User: ") {
                user = Some(name.to_owned());
            } else if let Some(value) = line.strip_prefix("DynamicUser: ") {
                of_the_moment = value == "yes";
            } else if let Some(command) = line.strip_prefix("Command Line: ")
                && in_start
            {
                programs.push(printed_program(command));
            }
        }
        let as_root = !of_the_moment
            && user
                .as_deref()
                .is_none_or(|user| user == "root" || user == "0");
        units.insert(
            name.to_owned(),
            ServiceRead {
                name: name.to_owned(),
                as_root,
                of_the_moment,
                programs,
            },
        );
    }
    units
}

/// The text of each file of `directory`, by its name.
fn files_of(directory: &Path) -> Vec<(String, String)> {
    let mut files: Vec<(String, String)> = std::fs::read_dir(directory)
        .expect("a directory of the crate's tests")
        .map(|entry| {
            let path = entry.expect("an entry").path();
            let name = path
                .file_name()
                .expect("a name")
                .to_string_lossy()
                .into_owned();
            (name, std::fs::read_to_string(&path).expect("a unit's text"))
        })
        .collect();
    files.sort();
    files
}

/// Every golden copy of the crate's, each module's cases in order.
fn golden_cases(golden: &Path) -> Vec<PathBuf> {
    let mut cases = Vec::new();
    for module in std::fs::read_dir(golden).expect("the goldens") {
        for case in std::fs::read_dir(module.expect("a module").path()).expect("its cases") {
            cases.push(case.expect("a case").path());
        }
    }
    cases.sort();
    cases
}

/// `entry` laid at `path` below `root`, the tree systemd loads, and put in
/// `image`, the tree the audit reads.
fn in_both_trees(root: &Path, image: &mut Rootfs, path: &str, entry: &Golden) {
    let at = root.join(path);
    std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
    match entry {
        Golden::File(text) => {
            image
                .put(
                    &format!("/{path}"),
                    Entry::file(text.as_bytes().to_vec(), 0o644),
                )
                .expect("a unit's path");
            std::fs::write(&at, text).expect("laid");
        }
        Golden::Link(target) => {
            image
                .link(&format!("/{path}"), target)
                .expect("a link's path");
            // A package's unit by its path in the laid tree; `/dev/null`,
            // a mask, as it is.
            let laid_target = match target.strip_prefix('/') {
                Some(inside) if target != "/dev/null" => root.join(inside),
                _ => PathBuf::from(target),
            };
            std::os::unix::fs::symlink(laid_target, &at).expect("linked");
        }
    }
}

/// Verifies: REQ-IMAGE-7. Technique: differential. Oracle: reference.
///
/// Every golden unit of the modules' -- each case's service units and
/// drop-ins, the packages' units of the fixtures beneath them -- read as
/// the audit reads them ([`services_read`]) and as the systemd the image
/// ships loads them (`systemd --test`, Debian's, pinned, decision 0077):
/// the same services, each running as root or a user of the moment alike,
/// and the programs of its `ExecStart=` commands alike, every difference a
/// finding.
#[test]
#[ignore = "an oracle: needs the pinned systemd, and the mechanism stage runs it"]
fn systemd_loads_every_golden_unit_as_the_audit_reads_it() {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let fixtures = files_of(&tests.join("fixtures/units"));
    let mut compared = 0;
    for case in golden_cases(&tests.join("golden")) {
        let golden = golden_units(&std::fs::read_to_string(&case).expect("a golden copy"));
        if !golden
            .iter()
            .any(|(path, _)| path.ends_with(".service") || path.contains(".service.d/"))
        {
            continue;
        }
        let temporary = tempfile::Builder::new()
            .prefix("atomos-loads-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let root = temporary.path();
        let mut image = Rootfs::new();
        for (name, text) in &fixtures {
            let path = format!("{SHIPPED}{name}");
            in_both_trees(root, &mut image, &path, &Golden::File(text.clone()));
        }
        for (path, entry) in &golden {
            in_both_trees(root, &mut image, path, entry);
        }
        // What the audit reads, but a template, which loads no unit of its
        // own.
        let read: Vec<ServiceRead> = services_read(&image)
            .into_iter()
            .filter(|service| !service.name.contains("@."))
            .collect();
        let names: Vec<&str> = read.iter().map(|service| service.name.as_str()).collect();
        std::fs::write(
            root.join(format!("{WRITTEN}atomos-differential.target")),
            format!("[Unit]\nWants={}\n", names.join(" ")),
        )
        .expect("the target");
        let out = atomos_testkit::run::pinned("/usr/lib/systemd/systemd")
            .args([
                "--test",
                "--system",
                "--unit=atomos-differential.target",
                "--no-pager",
            ])
            .env(
                "SYSTEMD_UNIT_PATH",
                format!(
                    "{}:{}",
                    root.join(WRITTEN).display(),
                    root.join(SHIPPED).display()
                ),
            )
            .output()
            .expect("systemd runs");
        let loaded = dumped(&String::from_utf8_lossy(&out.stdout));
        for service in &read {
            let theirs = loaded.get(&service.name).unwrap_or_else(|| {
                panic!(
                    "{}: systemd did not load {}:\n{}",
                    case.display(),
                    service.name,
                    String::from_utf8_lossy(&out.stderr)
                )
            });
            assert_eq!(service, theirs, "{}", case.display());
            compared += 1;
        }
    }
    assert!(compared > 100, "only {compared} units compared");
}
