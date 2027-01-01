// SPDX-License-Identifier: Apache-2.0

//! A person's app as a unit of the system's manager (decision 0396): the
//! template of its row of the table of apps, an instance for each person,
//! run under the app's own number -- the user and group of its short name
//! for the person its instance names --, in the person's app slice, bound
//! to the person's login, its one directory made by systemd under its
//! number once the person's apps' file system is mounted, and nothing of
//! the person's home in its view. A test program's manifest proves the
//! rendering, held to its golden copy; no app of the image's runs so yet,
//! each moving with its port onto atomos's own library (03-appnumberfirst
//! moves the Calculator).

mod common;

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Activation, AtBoot, Service, Stage};
use atomos_program_manifest::apps::{self, App};
use atomos_program_manifest::{
    Device, PersonCase, ProgramManifest, RUNTIME_DIRECTORY, Slice, User, WAYLAND_DISPLAY,
};

use common::units::{directives, values_of};

/// The row the test program runs under the number of: the Calculator's.
fn calculator() -> &'static App {
    apps::of_id("de.ts13.atomos.Calculator").expect("the Calculator's row")
}

/// The test program: an app under the Calculator's row's number, as an
/// app's manifest says it once it moves to its number -- its row's unit,
/// the person's app slice, the render node it draws on and the session's
/// display it is told.
fn test_app() -> ProgramManifest {
    let row = calculator();
    let mut program = ProgramManifest::new(row.stem(), "A test app under its own number")
        .running(&["/usr/bin/atomos-calculator"]);
    program.user = User::App(row.index);
    program.slice = Slice::Apps;
    program.devices.push(Device::GraphicsCompute);
    program
        .environment
        .insert(WAYLAND_DISPLAY, "/run/atomos-desktop/wayland-1".to_owned());
    program
}

/// The template `install` writes for `service`, an app's, or why it was
/// refused.
fn written_template(service: &Service) -> Result<String, String> {
    let mut rootfs = Rootfs::new();
    systemd::install(&mut rootfs, systemd::ID, service)
        .map_err(|error| atomos_error::said(&error))?;
    let file = format!("/etc/systemd/system/{}@.service", service.program.name);
    let text = rootfs
        .read(&file)
        .expect("the template is written")
        .to_vec();
    assert_eq!(
        rootfs.read(&format!(
            "/etc/systemd/system/{}.service",
            service.program.name
        )),
        None,
        "an app's unit is its template alone"
    );
    Ok(String::from_utf8(text).expect("a unit is text"))
}

/// Why `program`'s unit is refused; it must be.
fn why_refused(program: ProgramManifest) -> String {
    match written_template(&Service::declared(program)) {
        Ok(unit) => panic!("written:\n{unit}"),
        Err(why) => why,
    }
}

/// Verifies: R18.1, REQ-SEC-135. Technique: partition. Oracle: approved
/// (the unit's golden), specification (decision 0396 point 3, and the
/// appaccounts study's unit, its report's section 4).
#[test]
fn an_app_s_unit_is_its_row_s_template_run_under_its_own_number() {
    let unit = written_template(&Service::declared(test_app())).expect("written");
    common::golden_text("systemd/app-unit", &unit);
    let said = directives(&unit);
    let one = |directive: &str| said.get(directive).map(String::as_str);
    // Its number, by its record's name for the person its instance names,
    // and the group of the person's apps -- with the render nodes', whose
    // node it is granted, while images run Debian's systemd.
    assert_eq!(one("User"), Some("calculator-%i"));
    assert_eq!(one("Group"), Some("calculator-%i"));
    assert_eq!(values_of(&unit, "SupplementaryGroups"), ["apps-%i render"]);
    assert_eq!(values_of(&unit, "DeviceAllow"), ["/dev/dri/renderD128 rw"]);
    // In the person's app slice, while the person is logged in, once the
    // person's apps' file system is mounted.
    assert_eq!(one("Slice"), Some("user-%i-app.slice"));
    assert_eq!(values_of(&unit, "BindsTo"), ["user-runtime-dir@%i.service"]);
    assert_eq!(values_of(&unit, "After"), ["user-runtime-dir@%i.service"]);
    assert_eq!(
        one("AssertPathIsMountPoint"),
        Some("/var/lib/atomos-apps/%i")
    );
    // Its one directory, its own alone, under its number; and its runtime
    // directory, where it is told to find it.
    assert_eq!(one("StateDirectory"), Some("atomos-apps/%i/calculator"));
    assert_eq!(one("StateDirectoryMode"), Some("0700"));
    assert_eq!(one("RuntimeDirectory"), Some("atomos-apps/%i/calculator"));
    assert_eq!(one("RuntimeDirectoryMode"), Some("0700"));
    assert_eq!(
        values_of(&unit, "Environment"),
        [
            "XDG_RUNTIME_DIR=/run/atomos-apps/%i/calculator",
            "WAYLAND_DISPLAY=/run/atomos-desktop/wayland-1"
        ]
    );
    // No home in its view, its System V and POSIX objects removed as it
    // stops, which no login of its number's would, and no PID namespace of
    // its own: its uid is its own (D-20261231-0211-6).
    assert_eq!(one("ProtectHome"), Some("tmpfs"));
    assert_eq!(one("RemoveIPC"), Some("yes"));
    assert_eq!(one("ProtectProc"), Some("invisible"));
    assert!(!said.contains_key("PrivatePIDs"), "{unit}");
    assert!(!said.contains_key("DynamicUser"), "{unit}");
    // Started when it is used, by nothing at boot.
    assert!(!unit.contains("[Install]"), "{unit}");
}

/// Verifies: R18.1. Technique: partition. Oracle: specification (decision
/// 0396 point 6: the group of the person's apps; the render group only
/// for a program granted the render node).
#[test]
fn an_app_that_draws_on_nothing_is_in_its_person_s_apps_group_alone() {
    let mut program = test_app();
    program.devices.clear();
    let unit = written_template(&Service::declared(program)).expect("written");
    assert_eq!(values_of(&unit, "SupplementaryGroups"), ["apps-%i"]);
    assert!(values_of(&unit, "DeviceAllow").is_empty(), "{unit}");
}

/// Verifies: R18.1. Technique: partition. Oracle: specification (decision
/// 0396 point 7).
#[test]
fn a_program_of_the_person_s_runs_as_the_person_in_its_row_s_template() {
    let files = apps::of_id("de.ts13.atomos.Files").expect("Files' row");
    let mut program = ProgramManifest::new(files.stem(), "Files, as the person")
        .running(&["/usr/bin/atomos-files"]);
    program.user = User::Person(PersonCase::Files);
    program.slice = Slice::Apps;
    let unit = written_template(&Service::declared(program)).expect("written");
    let said = directives(&unit);
    assert_eq!(said.get("User").map(String::as_str), Some("%i"));
    assert!(
        !said.contains_key("Group"),
        "the person's own group: {unit}"
    );
    assert!(
        unit.contains("# As the person (decision 0396): this app opens, makes, moves"),
        "{unit}"
    );
    assert_eq!(
        said.get("Slice").map(String::as_str),
        Some("user-%i-app.slice")
    );
    assert_eq!(values_of(&unit, "BindsTo"), ["user-runtime-dir@%i.service"]);
    // Nothing of an app's own number: no directory of the apps', no
    // mount of theirs waited for, the baseline's home kept.
    for none in [
        "StateDirectory",
        "AssertPathIsMountPoint",
        "SupplementaryGroups",
    ] {
        assert!(!said.contains_key(none), "{none}: {unit}");
    }
    assert_eq!(said.get("ProtectHome").map(String::as_str), Some("yes"));
    assert!(!said.contains_key("PrivatePIDs"), "{unit}");
}

/// Verifies: R18.1. Technique: partition. Oracle: specification (decision
/// 0396 points 1, 3 and 4: every way a unit could leave its row).
#[test]
fn an_app_s_unit_says_nothing_but_its_own_row_s_number_in_its_own_view() {
    let cases: Vec<(ProgramManifest, &str)> = vec![
        (
            ProgramManifest {
                slice: Slice::Layer,
                ..test_app()
            },
            "a person's app runs in the person's app slice",
        ),
        (
            ProgramManifest {
                user: User::Fixed("someone".to_owned()),
                ..test_app()
            },
            "the person's app slice holds the person's apps alone",
        ),
        (
            ProgramManifest {
                user: User::App(atomos_accounts::app::AppIndex::new(998).expect("an index")),
                ..test_app()
            },
            "no row of the table of apps has the index 998",
        ),
        (
            ProgramManifest {
                name: "app-de.ts13.atomos.Weather".to_owned(),
                ..test_app()
            },
            "runs under the number of de.ts13.atomos.Calculator, whose unit is its row's \
             template, app-de.ts13.atomos.Calculator@.service",
        ),
        (
            ProgramManifest {
                groups: vec!["video".to_owned()],
                ..test_app()
            },
            "no other group (video) is an app's",
        ),
        (
            ProgramManifest {
                writable: vec!["/srv".to_owned()],
                ..test_app()
            },
            "keeps what it keeps in its own directory alone, atomos-apps/%i/calculator",
        ),
        (
            {
                let mut program = test_app();
                program.directories.state.push("elsewhere".to_owned());
                program
            },
            "it names no other directory and no path to write",
        ),
        (
            {
                let mut program = test_app();
                program
                    .environment
                    .insert(RUNTIME_DIRECTORY, "/run/user/1000".to_owned());
                program
            },
            "is told its runtime directory by its unit, its own",
        ),
        (
            ProgramManifest {
                persons_own: Some(atomos_program_manifest::PersonsOwn {
                    uid: 1000,
                    home: "/home/ada".to_owned(),
                    places: &[],
                    runtime: true,
                }),
                ..test_app()
            },
            "nothing of the person's bound in",
        ),
        (
            {
                let files = apps::of_id("de.ts13.atomos.Files").expect("Files' row");
                ProgramManifest {
                    user: User::Person(PersonCase::Console),
                    name: files.stem(),
                    ..test_app()
                }
            },
            "runs as the person for Console, whose programs' units are \
             app-de.ts13.atomos.Console",
        ),
    ];
    for (program, says) in cases {
        let why = why_refused(program);
        assert!(why.contains(says), "{why}\n  does not say: {says}");
    }
}

/// Verifies: R18.1. Technique: partition. Oracle: specification (decision
/// 0396 point 4: an app starts when the person uses it; the 02:11 ruling,
/// D-20261231-0211-6: no app has a PID namespace of its own).
#[test]
fn an_app_s_unit_starts_on_demand_in_the_machine_s_pid_namespace() {
    let row = calculator();
    // Wanted at boot, which no person's instance is.
    let mut started = Service::declared(test_app());
    started.activation = Activation {
        at_boot: Some(AtBoot {
            stage: Stage::MultiUser,
            because: "a test's",
        }),
        with: Vec::new(),
    };
    let why = written_template(&started).expect_err("refused");
    assert!(
        why.contains(&format!(
            "{} is a person's app, a template of the person's instances, which starts when the \
             person uses it",
            row.stem()
        )),
        "{why}"
    );
    // A PID namespace of its own is a service account's alone.
    let why = why_refused(ProgramManifest {
        pids: atomos_program_manifest::Pids::Own,
        ..test_app()
    });
    assert!(
        why.contains("a PID namespace of its own is a service account's"),
        "{why}"
    );
}
