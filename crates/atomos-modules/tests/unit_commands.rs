// SPDX-License-Identifier: Apache-2.0

//! A unit's commands: every one names its program by its path, in every
//! field a command is written from, or the unit is refused (systemd.service(5),
//! "Command lines").

mod common;

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Service};
use atomos_program_manifest::{Command, Kind, ProgramManifest};

use common::units::{BUILDER, plain, unit_of};

/// A service for each field a unit's command is written from, with `argv`
/// as that command, and the directive that says it.
fn in_each_field(argv: &[&str]) -> [(&'static str, &'static str, Service); 7] {
    let words: Vec<String> = argv.iter().map(|word| (*word).to_owned()).collect();
    [
        (
            "start",
            "ExecStart",
            Service::declared(plain().running(argv)),
        ),
        (
            "start_before",
            "ExecStartPre",
            Service::declared(ProgramManifest {
                start_before: vec![words.clone()],
                ..plain()
            }),
        ),
        (
            "start_after",
            "ExecStartPost",
            Service::declared(ProgramManifest {
                start_after: vec![words.clone()],
                ..plain()
            }),
        ),
        (
            "stop_after",
            "ExecStopPost",
            Service::declared(ProgramManifest {
                stop_after: vec![words.clone()],
                ..plain()
            }),
        ),
        (
            "reload",
            "ExecReload",
            Service::declared(ProgramManifest {
                reload: words,
                ..plain()
            }),
        ),
        (
            "commands",
            "ExecStart",
            Service::declared(ProgramManifest {
                kind: Kind::Oneshot,
                commands: vec![Command::of(argv)],
                ..ProgramManifest::new("thing", "A thing that runs")
            }),
        ),
        (
            "run_if",
            "ExecCondition",
            Service {
                run_if: vec![Command::of(argv)],
                ..Service::declared(plain())
            },
        ),
    ]
}

/// Technique: equivalence partitioning over every field a command is said
/// in and over the first word's forms: a path, each prefix systemd reads
/// before a path, a name it searches for, an empty word, and a command of
/// no words. Oracle: systemd.service(5), "Command lines" -- a first word
/// that is no path is read for its prefixes (`-`, `@`, `:`, `+`, `!`, `!!`,
/// `|`) or searched for, and an empty line resets the lines before it, so
/// the unit would run otherwise than described.
#[test]
fn every_command_of_a_unit_names_its_program_by_its_path() {
    let refused = |field: &str, service: &Service| {
        let mut rootfs = Rootfs::new();
        let said =
            atomos_error::said(&systemd::install(&mut rootfs, BUILDER, service).expect_err(field));
        assert!(
            said.contains("does not name its program by its path")
                && said.contains("thing service"),
            "{field}: {said}"
        );
        assert!(rootfs.entries().is_empty(), "{field}: {said}");
    };
    for first in [
        "+/usr/bin/true",
        "!/usr/bin/true",
        "!!/usr/bin/true",
        "-/usr/bin/true",
        "@/usr/bin/true",
        ":/usr/bin/true",
        "|true",
        "true",
        "",
    ] {
        for (field, _, service) in in_each_field(&[first, "x"]) {
            refused(field, &service);
        }
    }
    // A step of no words would write an empty line, which resets the
    // steps before it; an empty start or reload writes no line at all.
    for (field, _, service) in in_each_field(&[]) {
        if field == "start" || field == "reload" {
            continue;
        }
        refused(field, &service);
    }
    // A program by its path is written, on the line of its field.
    for (field, directive, service) in in_each_field(&["/usr/lib/atomos/step", "--once"]) {
        let unit = unit_of(&service);
        assert!(
            unit.lines()
                .any(|line| line == format!("{directive}=/usr/lib/atomos/step --once")),
            "{field}: {unit}"
        );
    }
}
