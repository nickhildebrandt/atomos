// SPDX-License-Identifier: Apache-2.0

//! The audit's readers of units and udev rules (`atomos_engine::makeshift`)
//! against the programs they read for (§7, oracle tests): what systemd and
//! udev do not read as written is what the audit cannot read, and the
//! program systemd starts is the one the audit follows.
//!
//! Verifies: the owner's hard rule of 2026-12-23 (CONTRIBUTING §3), "what
//! the audit cannot read is a finding, never skipped". Technique:
//! equivalence partitioning over systemd.syntax(7)'s escapes and quoting,
//! systemd.service(5)'s continued lines, prefixes and separators,
//! systemd.unit(5)'s specifiers, and udev(7)'s keys, operators and values.
//! Oracle: the reference programs -- `systemd-analyze verify` and `udevadm
//! verify` -- each case asked of both.

use std::collections::{BTreeMap, BTreeSet};

use atomos_config::makeshift::Kind;
use atomos_engine::makeshift::found;
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

/// What the reference program `argv` says: whether it ended 0, and its
/// standard output and error together.
fn reference_says(argv: &[std::ffi::OsString]) -> (bool, String) {
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("the reference program runs");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// What the audit finds of the file `text` at `path` in a tree whose
/// `/usr/bin/true` is a script: each kind it finds, and whether the
/// program the file starts is `/usr/bin/true`, which a script there is
/// found as only where something starts it.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn audited(path: &str, text: &str) -> (BTreeSet<Kind>, bool) {
    let mut entries = BTreeMap::new();
    entries.insert(
        "usr/bin/true".to_owned(),
        Entry::file(b"#!/bin/sh\n".to_vec(), 0o755),
    );
    entries.insert(
        "usr/bin/env".to_owned(),
        Entry::file(b"\x7fELF".to_vec(), 0o755),
    );
    let mut link = Entry::file(Vec::new(), 0o777);
    link.content = Content::Symlink("usr/bin".to_owned());
    entries.insert("bin".to_owned(), link);
    entries.insert(
        path.to_owned(),
        Entry::file(text.as_bytes().to_vec(), 0o644),
    );
    let directories: Vec<String> = entries
        .keys()
        .flat_map(|file| {
            file.match_indices('/')
                .map(|(at, _)| file[..at].to_owned())
                .collect::<Vec<_>>()
        })
        .collect();
    for directory in directories {
        entries
            .entry(directory)
            .or_insert_with(|| Entry::directory(0o755));
    }
    let image = Rootfs::seeded(entries).expect("a tree the image can hold");
    let mut kinds = BTreeSet::new();
    let mut started = false;
    for one in found(&image, &BTreeSet::new()) {
        if one.finding.path == "usr/bin/true" {
            started = true;
        } else {
            kinds.insert(one.finding.kind);
        }
    }
    (kinds, started)
}

/// What systemd warns of where it reads a unit's line otherwise than
/// written, or not at all.
const SYSTEMD_UNREAD: &[&str] = &[
    "Ignoring unknown escape sequences",
    "Unbalanced quoting",
    "Failed to resolve unit specifiers",
    "Failed to resolve specifiers",
    "Invalid escape",
];

/// What systemd says where the program a unit starts is not there, or
/// where the unit starts none.
const SYSTEMD_NOT_STARTED: &[&str] = &["is not executable", "Refusing", "has no ExecStart"];

/// Units' `[Service]` sections, each as a case: its text.
const UNITS: &[&str] = &[
    "ExecStart=/usr/bin/true",
    "ExecStart=/usr/bin/\\x74rue",
    "ExecStart=/usr/bin/\\164rue a",
    "ExecStart=/usr/bin/\\u0074rue",
    "ExecStart=/usr/bin/\\U00000074rue",
    "ExecStart=\"/usr/bin/true\" a",
    "ExecStart=/usr/bin/t\"ru\"e",
    "ExecStart='/usr/bin/true'",
    "ExecStart=/usr/bin/true \\a\\b\\f\\n\\r\\t\\v\\\\\\\"\\'\\s",
    "ExecStart=/usr/bin/true ; /usr/bin/true",
    "ExecStart=-/usr/bin/true \\;",
    "ExecStart=/usr/bin/true %n %N %p %t %S %C %L %E %T %V %%",
    "ExecStart=/usr/bin/\\x74rux",
    "ExecStart=/usr/bin/true \\q",
    "ExecStart=/usr/bin/true a\\ b",
    "ExecStart=/usr/bin/true \"open",
    "ExecStart=/usr/bin/true \\x00",
    "ExecStart=/usr/bin/true \\400",
    "ExecStart=/usr/bin/true \\uD800",
    "ExecStart=/usr/bin/true \\U0000D800",
    "ExecStart=/usr/bin/true \\uFFFE \\xff",
    "ExecStart=/usr/bin/tru\\xff",
    "ExecStart=/usr/bin/true %z",
    "ExecStart=/usr/bin/env \\\n# a comment\n  /usr/bin/true",
    "ExecStart=/usr/bin/env \\\n; a comment \\\n  /usr/bin/true",
    "Description=a \\\n# a comment\nExecStart=/usr/bin/true",
    "ExecStart=/usr/bin/true\n# ExecStart=/usr/bin/\\q",
];

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn a_unit_s_command_line_is_read_as_systemd_reads_it() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-makeshift-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let mut differ = Vec::new();
    for (at, section) in UNITS.iter().enumerate() {
        let name = format!("case{at}.service");
        let text = format!("[Unit]\nDescription=a case\n[Service]\nType=oneshot\n{section}\n");
        let unit = temporary.path().join(&name);
        std::fs::write(&unit, &text).expect("the unit is written");
        let (_, output) = reference_says(&atomos_testkit::systemd::verify(&[&unit]));
        let unread = SYSTEMD_UNREAD.iter().any(|said| output.contains(said));
        let started = !unread && !SYSTEMD_NOT_STARTED.iter().any(|said| output.contains(said));
        let (kinds, followed) = audited(&format!("etc/systemd/system/{name}"), &text);
        let unreadable = kinds.contains(&Kind::Unreadable);
        if (unreadable, followed) != (unread, started) {
            differ.push(format!(
                "{section:?}: the audit {} and {}; systemd {} and {}:\n{output}",
                if unreadable {
                    "cannot read it"
                } else {
                    "reads it"
                },
                if followed {
                    "follows /usr/bin/true"
                } else {
                    "follows nothing"
                },
                if unread {
                    "does not read it as written"
                } else {
                    "reads it"
                },
                if started {
                    "starts /usr/bin/true"
                } else {
                    "starts nothing"
                },
            ));
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

/// udev rule files, each as a case: its text.
const RULES: &[&str] = &[
    "ACTION==\"add\", RUN+=\"/usr/bin/true\"",
    "ACTION==\"add\", RUN+=e\"/usr/bin/\\x74rue \\t\\\"\"",
    "ACTION==\"add\",RUN{program}+=\"/usr/bin/true \\\"a\\\"\" , TAG-=\"x\"",
    "KERNEL==\"sd*\", IMPORT{program}=\"/usr/bin/true %k\"",
    "KERNEL==\"sd*\", PROGRAM=\"/usr/bin/true\", RESULT==\"x\"",
    "ACTION==\"add\", \\\n  RUN+=\"/usr/bin/true\"",
    "ACTION==\"add\", \\\n# a comment\n  RUN+=\"/usr/bin/true\"",
    "SUBSYSTEM==\"net\", ENV{A}=\"b\", RUN{builtin}+=\"net_id\"",
    "FOO==\"x\", RUN+=\"/usr/bin/true\"",
    "RUN+=e\"\\q\"",
    "RUN+=e\"\\x00\"",
    "RUN+=e\"/usr/bin/true \\uD800 \\xff\"",
    "RUN+=\"/usr/bin/true\"junk",
    "RUN+=\"/usr/bin/true",
    "RUN+=/usr/bin/true",
    "RUN{bogus}+=\"/usr/bin/true\"",
    "IMPORT{bogus}=\"/usr/bin/true\"",
    "RUN =< \"/usr/bin/true\"",
    "ENV{A=\"b\"",
];

#[test]
#[ignore = "an oracle: needs udevadm, and the mechanism stage runs it"]
fn a_udev_rule_is_read_as_udev_reads_it() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-makeshift-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let mut differ = Vec::new();
    for (at, rule) in RULES.iter().enumerate() {
        let name = format!("90-case{at}.rules");
        let file = temporary.path().join(&name);
        let text = format!("{rule}\n");
        std::fs::write(&file, &text).expect("the rule is written");
        let argv = ["udevadm", "verify", "--no-style"]
            .into_iter()
            .map(std::ffi::OsString::from)
            .chain([file.as_os_str().to_owned()])
            .collect::<Vec<_>>();
        let (read, output) = reference_says(&argv);
        let (kinds, _) = audited(&format!("etc/udev/rules.d/{name}"), &text);
        let unreadable = kinds.contains(&Kind::Unreadable);
        if unreadable == read {
            differ.push(format!(
                "{rule:?}: the audit {}; udev {}:\n{output}",
                if unreadable {
                    "cannot read it"
                } else {
                    "reads it"
                },
                if read { "reads it" } else { "does not" },
            ));
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}
