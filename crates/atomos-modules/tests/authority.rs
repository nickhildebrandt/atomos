// SPDX-License-Identifier: Apache-2.0

//! The authority module: atomos's own polkit laid on every image -- its
//! account, its unit, its name on the system bus (decision 0297 point 4;
//! roadmap M4.125). Its table is the build's, compiled as the image's
//! caches are made (the engine's `image_caches::authority`).

mod common;

use atomos_modules::authority::{BUS_FILE, POLICY, policy};

use common::build;
use common::files::text;
use common::sandboxes::Recording;

/// Requirement: every image answers polkit's name with atomos's own
/// authority (decision 0297 point 4): its own account, no capability, every
/// process's files readable to it and nothing else of the baseline lifted,
/// started by the system bus for its name; the bus's policy lets its
/// account alone own the name and everybody call it; its unit hands it
/// its table's place, and it runs under its own enforced profile, loaded
/// before it starts by the one loader (D-20261230-0038-3, D-20261230-1133);
/// all of it declared by the module, which plans no step of its own.
/// Technique: the bare image's files read.
/// Oracle: dbus-daemon(1)'s activation files and polkit's own
/// `org.freedesktop.PolicyKit1.conf`.
#[test]
fn every_image_answers_polkit_s_name_with_atomos_s_own_authority() {
    let image = build("", &Recording::default());
    let unit = text(&image, "/etc/systemd/system/atomos-authority.service");
    for line in [
        "ExecStart=/usr/lib/atomos/atomos-authority /usr/lib/atomos-authority/table.json\n",
        "Type=notify\n",
        "User=atomos-authority\n",
        "CapabilityBoundingSet=\n",
        "RestrictAddressFamilies=AF_UNIX\n",
        "ProcSubset=pid\n",
        "NoNewPrivileges=yes\n",
        "SystemCallFilter=@system-service memfd_secret\n",
        "TasksMax=2\n",
        "MemoryMax=96M\n",
        "StartLimitIntervalSec=0\n",
        "Restart=on-failure\nRestartSec=1s\nRestartSteps=6\nRestartMaxDelaySec=1min\n",
    ] {
        assert!(unit.contains(line), "{line:?} in {unit}");
    }
    // Its one exception's reason is said where its walls are
    // (`Exception::Authority`): a declared unit carries no comment.
    assert!(!unit.contains("ProtectProc="), "{unit}");
    // Under its own profile, enforced and loaded before it starts by the
    // one loader of every enforced profile (D-20261230-0038-3,
    // D-20261230-1133), which its unit wants and is ordered after.
    let loader = "atomos-apparmor-profiles.service";
    assert!(
        unit.contains("\nAppArmorProfile=atomos-authority\n"),
        "{unit}"
    );
    for directive in ["Wants=", "After="] {
        assert!(
            unit.lines().any(|line| line
                .strip_prefix(directive)
                .is_some_and(|units| units.split_whitespace().any(|named| named == loader))),
            "{directive}{loader} in {unit}"
        );
    }
    assert!(
        text(&image, "/etc/apparmor.d/atomos-authority").contains("profile \"atomos-authority\" {"),
        "its profile"
    );
    assert!(
        text(&image, &format!("/etc/systemd/system/{loader}"))
            .lines()
            .any(
                |line| line.starts_with("ExecStart=/usr/sbin/apparmor_parser --replace ")
                    && line
                        .split_whitespace()
                        .any(|word| word == "/etc/apparmor.d/atomos-authority")
            ),
        "its loader"
    );
    // Started by the bus alone: nothing wants it.
    assert!(!unit.contains("WantedBy="), "{unit}");
    let passwd = text(&image, "/etc/passwd");
    assert!(
        passwd
            .lines()
            .any(|line| line.starts_with("atomos-authority:")
                && line.ends_with(":/nonexistent:/usr/sbin/nologin")),
        "{passwd}"
    );
    // XML from its first line: the bus reads a file with a `#` line as no
    // configuration.
    assert_eq!(text(&image, POLICY), policy());
    assert!(text(&image, BUS_FILE).ends_with(
        "[D-BUS Service]\nName=org.freedesktop.PolicyKit1\nExec=/bin/false\n\
         User=atomos-authority\nSystemdService=atomos-authority.service\n"
    ));
    // Its table is the build's, made as the image's caches are
    // (`atomos_engine::image_caches::authority`), at the place its unit
    // hands it.
    assert!(unit.contains(atomos_authority_model::table::LAID), "{unit}");
}

/// Requirement: the name the bus starts the authority for, and lets its
/// account own, is the one the program takes. Technique: the activation
/// file read. Oracle: the program's own constant.
#[test]
fn the_name_the_bus_starts_the_authority_for_is_the_one_it_takes() {
    assert_eq!(
        atomos_modules::authority::bus_file(
            &atomos_objects::UnitName::read("atomos-authority.service")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        )
        .lines()
        .find_map(|line| line.strip_prefix("Name=")),
        Some(atomos_authority_model::bus::NAME)
    );
    assert_eq!(atomos_modules::authority::UNIT, "atomos-authority");
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_the_authority_s_unit_under_its_ceiling() {
    // Technique: an independent oracle -- systemd's own scoring of the unit
    // as the build writes it. Oracle: the ceiling the unit says, which the
    // booted machine holds it to (`hardening:confined/atomos-authority.service`).
    use atomos_config::expectations::AUTHORITY_UNIT;
    let image = build("", &Recording::default());
    let unit = text(&image, &format!("/etc/systemd/system/{AUTHORITY_UNIT}"));
    let ceiling = atomos_modules::systemd::exposure::said(&unit).expect("a ceiling");
    let temporary = common::oracle::scratch("atomos-authority-unit-");
    let root = temporary.path();
    common::oracle::laid_out(
        &image,
        &["etc/systemd/system/", "etc/passwd", "etc/group"],
        root,
    );
    let program = root.join(&atomos_programs::AUTHORITY.path[1..]);
    std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
    std::fs::write(&program, b"").expect("laid");
    let out = atomos_testkit::run::Run::new("systemd-analyze")
        .args([
            "security".to_owned(),
            "--offline=true".to_owned(),
            format!("--root={}", root.display()),
            format!("--threshold={}", ceiling.0),
            AUTHORITY_UNIT.to_owned(),
        ])
        .env("LANG", "C")
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .expect("systemd-analyze runs");
    let said = String::from_utf8_lossy(&out.stdout);
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
    assert!(
        out.status.success(),
        "{AUTHORITY_UNIT} over {ceiling}: {score}\n{said}"
    );
    // The score read back into the run's evidence.
    eprintln!("{AUTHORITY_UNIT}: {score}");
}
