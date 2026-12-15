// SPDX-License-Identifier: Apache-2.0

//! What a unit asks before it starts: the conditions of a service this
//! module writes -- a value as it is, a `%` doubled, or a path of the
//! machine's own ID through systemd's `%m` -- and those it lays over a unit
//! a package shipped, in a drop-in that resets them first. And where a
//! service's standard error goes.

mod common;

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Checked, Conditions, Output, Service};

use common::units::{PACKAGED_KEYGEN, directives, plain, unit_of};

#[test]
fn a_condition_says_a_percent_as_it_is_and_the_machine_s_id_as_systemd_s_specifier() {
    // A `%` in a value is no specifier, doubled; the machine's ID is `%m`,
    // which systemd fills in as it loads the unit -- around it, a `%` is
    // still doubled.
    let service = Service {
        conditions: vec![
            (
                "ConditionPathExists".to_owned(),
                Checked::Literal("/srv/50%".to_owned()),
            ),
            (
                "ConditionPathExists".to_owned(),
                Checked::AroundMachineId("!/var/log/%journal/".to_owned(), "/a%b".to_owned()),
            ),
        ],
        ..plain()
    };
    let unit = unit_of(&service);
    assert!(unit.contains("\nConditionPathExists=/srv/50%%\n"), "{unit}");
    assert!(
        unit.contains("\nConditionPathExists=!/var/log/%%journal/%m/a%%b\n"),
        "{unit}"
    );
    // Said nowhere else, and nothing on the console.
    assert!(!unit.contains("StandardError="), "{unit}");
}

#[test]
fn a_service_on_the_console_says_its_standard_error_there_as_well() {
    let service = Service {
        standard_error: Output::JournalAndConsole,
        ..plain()
    };
    assert_eq!(
        directives(&unit_of(&service))["StandardError"],
        "journal+console"
    );
}

#[test]
fn a_condition_a_unit_cannot_say_is_refused() {
    // A directive that is no condition would be a unit that runs a command
    // nobody asked for; a value with a space at its end one systemd trims.
    for ((directive, value), named) in [
        (
            ("ExecStart", "/bin/true"),
            "ExecStart=\"/bin/true\" is not a condition",
        ),
        (
            ("ConditionVirtualization", " kvm"),
            "ConditionVirtualization=\" kvm\" is not a condition",
        ),
    ] {
        let service = Service {
            conditions: vec![(directive.to_owned(), Checked::Literal(value.to_owned()))],
            ..plain()
        };
        let mut rootfs = Rootfs::new();
        let error = systemd::install(&mut rootfs, &service).expect_err("it cannot be said");
        let said = error.to_string();
        assert!(said.contains("thing") && said.contains(named), "{said}");
        assert!(!rootfs.exists("/etc/systemd/system/thing.service"));
    }
}

// --- conditions laid over a packaged unit --------------------------------

/// Conditions for the keygen unit: the two it had, one about the keys, and a
/// `%` that systemd would otherwise read as a specifier.
const ASKED: &[(&str, &str)] = &[
    ("ConditionPathIsReadWrite", "/etc/ssh"),
    ("ConditionPathIsSymbolicLink", "!/etc/ssh"),
    ("ConditionPathExists", "!/etc/ssh/ssh_host_ed25519_key"),
    ("ConditionPathExists", "!/etc/ssh/100%"),
];

fn keygen_conditions() -> Conditions<'static> {
    Conditions {
        unit: "sshd-keygen.service",
        because: &["The keys, not the boot.", "", "A second paragraph."],
        asked: ASKED,
    }
}

/// The drop-in `condition` writes for the keygen unit.
fn drop_in() -> String {
    let mut rootfs = Rootfs::new();
    systemd::condition(&mut rootfs, &keygen_conditions())
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    String::from_utf8(
        rootfs
            .read("/etc/systemd/system/sshd-keygen.service.d/10-atomos.conf")
            .expect("the drop-in is written")
            .to_vec(),
    )
    .expect("a drop-in is text")
}

#[test]
fn a_drop_in_resets_the_conditions_before_it_asks_its_own() {
    let written = drop_in();
    // After the line that says who wrote the file, which every file of ours
    // starts with.
    let lines: Vec<&str> = written
        .lines()
        .skip_while(|line| *line != "[Unit]")
        .collect();
    assert!(!lines.is_empty(), "{written}");
    // The reasons first, an empty one as a bare `#` rather than a trailing
    // space.
    assert_eq!(
        &lines[1..4],
        ["# The keys, not the boot.", "#", "# A second paragraph."]
    );

    // One empty condition, before every one that is asked: the reset clears
    // what came before it in the unit, and would clear what came after.
    let conditions: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| line.starts_with("Condition"))
        .collect();
    assert_eq!(
        conditions,
        [
            "ConditionPathExists=",
            "ConditionPathIsReadWrite=/etc/ssh",
            "ConditionPathIsSymbolicLink=!/etc/ssh",
            "ConditionPathExists=!/etc/ssh/ssh_host_ed25519_key",
            "ConditionPathExists=!/etc/ssh/100%%",
        ]
    );
}

#[test]
fn what_a_drop_in_cannot_say_as_it_was_given_is_refused() {
    let unit = |unit| Conditions {
        unit,
        ..keygen_conditions()
    };
    let asking = |asked| Conditions {
        asked,
        ..keygen_conditions()
    };
    for (conditions, named) in [
        (unit("../ssh.service"), "not a unit's name"),
        (unit("ssh"), "not a unit's name"),
        (unit(".service"), "not a unit's name"),
        (unit("ssh service"), "not a unit's name"),
        (
            Conditions {
                because: &["one\nand another"],
                ..keygen_conditions()
            },
            "is not one line",
        ),
        (
            asking(&[("ExecStart", "/bin/true")]),
            "ExecStart is not a condition",
        ),
        (
            asking(&[("Condition", "x")]),
            "Condition is not a condition",
        ),
        (
            asking(&[("ConditionPath-Exists", "/x")]),
            "is not a condition",
        ),
        (asking(&[("ConditionPathExists", "")]), "cannot be written"),
        (
            asking(&[("ConditionPathExists", " /x")]),
            "cannot be written",
        ),
        (
            asking(&[("ConditionPathExists", "/x\\")]),
            "cannot be written",
        ),
        (
            asking(&[("ConditionPathExists", "/x\ny")]),
            "cannot be written",
        ),
    ] {
        let mut rootfs = Rootfs::new();
        let error = systemd::condition(&mut rootfs, &conditions).expect_err(named);
        let said = error.to_string();
        assert!(
            said.contains(named) && said.contains(conditions.unit),
            "{said}"
        );
        assert!(
            rootfs.entries().is_empty(),
            "nothing is written for a refusal: {said}"
        );
    }
}

#[test]
#[ignore = "an oracle: needs systemd, and the mechanism stage runs it"]
fn systemd_reads_exactly_the_conditions_a_drop_in_lays_over_a_unit() {
    use std::process::Command;

    // The packaged unit and the drop-in side by side, where systemd looks for
    // both, and a target to load them through.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-conditions-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let drop_ins = directory.join("sshd-keygen.service.d");
    std::fs::create_dir_all(&drop_ins).expect("a directory for the units");
    std::fs::write(directory.join("sshd-keygen.service"), PACKAGED_KEYGEN).expect("the unit");
    std::fs::write(drop_ins.join("10-atomos.conf"), drop_in()).expect("the drop-in");
    std::fs::write(
        directory.join("atomos-test.target"),
        "[Unit]\nWants=sshd-keygen.service\n",
    )
    .expect("the target");

    let out = Command::new("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("systemd runs in test mode");
    let printed = String::from_utf8_lossy(&out.stdout);

    // Its conditions, as it lists them: `ConditionPathExists: !/x untested`.
    let unit = printed
        .split("→ Unit ")
        .find(|section| section.starts_with("sshd-keygen.service:"))
        .unwrap_or_else(|| panic!("systemd did not load the unit:\n{printed}"));
    let mut asked: Vec<String> = unit
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("Condition"))
        .filter_map(|line| line.strip_suffix(" untested"))
        .map(|line| line.replacen(": ", "=", 1))
        .collect();
    asked.sort();

    // The first boot is no longer asked; the rest is, and the `%` is a `%`.
    let mut expected: Vec<String> = ASKED
        .iter()
        .map(|(directive, value)| format!("{directive}={value}"))
        .collect();
    expected.sort();
    assert_eq!(asked, expected, "{unit}");
}
