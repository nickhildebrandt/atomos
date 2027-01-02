// SPDX-License-Identifier: Apache-2.0

//! The desktop module's own tests, in a file of their own beside the
//! module they hold (C-LENGTH-1: the module grew past 3000 lines with them).
//!
//! What the module writes, by itself; what it does to an image is
//! `tests/desktop.rs`'s.

use atomos_desktop_entry::keyfile::{Unwritable, Value};
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_program_manifest::{Kind, Patience, PersonsOwn, Preserved, Restart, Slice, User};

use super::{
    AFTER_THE_BAR, BUS, BUS_ADDRESS, ENVIRONMENT, PANEL_PATIENCE, SESSION, SHELL_RECOVERY, SOCKET,
    UNITS, alarms_entry, app_unit, bar_point, clipboard_history_unit, entry_of, files,
    greeter_session, persons_steps, scans_step, session_manager, shell_units, unit, units,
};
use crate::systemd::person::{self, Unit};

/// Verifies: REQ-PERM-269. Technique: partition. Oracle: specification.
///
/// An app is described with its profile, its ID the table's identifier
/// -- the unit's name, the bus name and the profile's `app` one ID --
/// and an app with no app's ID is refused before anything of it is
/// written, naming the app and what an ID is. The table's identifiers
/// are names in reverse-domain notation, checked as they are compiled,
/// so the app without one is the one left to refuse.
#[test]
fn an_app_is_described_with_its_profile_and_refused_without_an_app_s_id() {
    static UNNAMED: atomos_programs::Program = atomos_programs::Program {
        identifier: None,
        ..atomos_programs::CLOCKS
    };
    let Ok(Unit::App { profile, .. }) = app_unit(&atomos_programs::CLOCKS) else {
        panic!("the Clocks' unit");
    };
    assert_eq!(profile.app.as_str(), "de.ts13.atomos.Clocks");
    assert_eq!(
        profile,
        atomos_app_profile::AppProfile::new(profile.app.clone())
    );
    let refusal = app_unit(&UNNAMED).expect_err("no app's ID");
    assert_eq!(
        refusal.to_string(),
        "desktop: atomos-clocks is an app of the atomos \
         Desktop whose identifier in the table of programs names neither its unit nor its \
         profile: \"\" is no app's ID: two or more elements of ASCII letters, digits, \
         `_` and `-`, separated by `.`, none empty and none beginning with a digit, and every \
         name of its unit 255 bytes at most"
    );
}

#[test]
fn a_service_s_step_is_laid_where_the_root_takes_its_program_and_nowhere_else() {
    // Requirement: the scan service's step is a session's where the
    // Desktop root takes the scan service, and no session's where it
    // does not -- the step is the program's, as the alarms' and the
    // power service's are theirs. No configuration takes it yet
    // (M22.130), so the root's programs are given. Technique:
    // equivalence partitioning, the program taken or not. Oracle: the
    // scan service's own step, by its summary.
    let declared = atomos_config::error::Location { line: 1, column: 1 };
    let scans = scans_step("ada", declared).summary;
    let summaries = |programs: &[&'static atomos_programs::Program]| -> Vec<String> {
        persons_steps(
            "ada",
            declared,
            programs,
            Vec::new(),
            &crate::systemd::Keyed::default(),
        )
        .map(|step| step.summary)
        .collect()
    };
    let without = summaries(&[&atomos_programs::COMPOSITOR]);
    let with = summaries(&[&atomos_programs::COMPOSITOR, &atomos_programs::SCAND]);
    assert!(!without.contains(&scans), "{without:?}");
    assert_eq!(with.iter().filter(|summary| **summary == scans).count(), 1);
    assert_eq!(with.len(), without.len() + 1, "{with:?}");
}

#[test]
fn the_session_s_unit_starts_the_compositor_itself_told_the_person_s_bus() {
    // The compositor's own program first, never a wrapper; the bus
    // bound in for the person's id, by its address, and the session's
    // target it starts there.
    assert_eq!(
        unit("ada", Some(1000)).program.start,
        [
            atomos_programs::COMPOSITOR.path,
            "--bus",
            "unix:path=/run/atomos-desktop/bus",
            "--session-target",
            "atomos-desktop.target",
            "--state",
            "/run/atomos-desktop/state/atomos-compositor"
        ]
    );
    // The address is the socket's: the path the bus is bound at, which
    // holds no byte an address escapes.
    assert_eq!(BUS_ADDRESS.strip_prefix("unix:path="), Some(BUS));
    assert!(
        BUS.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_/.".contains(&byte)),
        "{BUS}"
    );
    // As the plan writes it, before the account's id is known: no bus
    // bound, and none told.
    assert_eq!(
        unit("ada", None).program.start,
        [
            atomos_programs::COMPOSITOR.path,
            "--state",
            "/run/atomos-desktop/state/atomos-compositor"
        ]
    );
}

/// Requirement: the compositor sees, of the person's own, the
/// directory of its state alone -- written, from the one list the
/// storage module makes it from -- and the person's bus, never the
/// person's runtime directory; once the home is mounted (decision
/// 0361, the coordinator's ruling of 2026-12-25: one way, the person's
/// own). Technique: the unit's model read back. Oracle: the list.
#[test]
fn the_person_s_directory_of_the_compositor_s_state_is_bound_in_once_the_home_is_mounted() {
    let service = unit("ada", Some(1000));
    assert_eq!(
        service.program.persons_own,
        Some(PersonsOwn {
            uid: 1000,
            home: "/home/ada".to_owned(),
            places: &atomos_programs::COMPOSITOR_HOME_PLACES,
            runtime: false,
        })
    );
    assert!(
        atomos_programs::COMPOSITOR_HOME_PLACES
            .iter()
            .all(|place| place.writes)
    );
    assert_eq!(service.mounts, ["/home/ada"]);
    // As the plan writes it, before the account's id is known: no
    // person's own seen.
    assert_eq!(unit("ada", None).program.persons_own, None);
}

/// Requirement: the compositor may end an app's unit by its group's
/// `cgroup.kill` (Force Quit, measurement 0423), and may write no other
/// group: the person's own manager's subtree is its one control group
/// path written, left out where it is not there. Technique: the unit
/// with the account's id and before it is known. Oracle: systemd's
/// placement of a person's manager, `user@<uid>.service` in
/// `user-<uid>.slice` of `user.slice`.
#[test]
fn the_session_s_unit_writes_the_groups_of_the_person_s_own_manager_alone() {
    assert_eq!(
        unit("ada", Some(1000)).program.writable,
        ["-/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service"]
    );
    assert_eq!(unit("ada", None).program.writable, Vec::<String>::new());
}

/// Requirement: each of the shell's components is a system unit of its
/// own, run as the person in the person's session slice, started with
/// the session once the compositor serves and stopped with it, started
/// again after growing waits whenever it ends by itself (D-20261222-2030,
/// D-20261223-0720-3, D-20261223-0822; M22.12: back within its wait and 0.9 s;
/// the coordinator's ruling of 2026-12-23 22:15: never given up). Technique: property
/// over every component. Oracle: the decisions' form, and the one name
/// and slice atomos-peer writes, which the compositor grants by.
#[test]
fn each_component_of_the_shell_is_a_unit_of_the_person_s_session_bound_to_it() {
    let session = unit("ada", Some(1000));
    // Up once it serves, which each part is ordered after.
    assert_eq!(session.program.kind, Kind::Notify);
    let parts = shell_units("ada", Some(1000));
    assert_eq!(parts.len(), atomos_programs::SHELL_PARTS.len());
    for (part, word) in parts.iter().zip(atomos_programs::SHELL_PARTS) {
        assert_eq!(
            format!("{}.service", part.program.name),
            atomos_peer::unit::session_part(atomos_programs::SHELL.name, word)
        );
        assert_eq!(part.program.start, [atomos_programs::SHELL.path, word]);
        assert_eq!(part.program.user, User::Fixed("ada".to_owned()));
        assert_eq!(part.program.slice, Slice::Session(1000));
        assert_eq!(
            part.program.persons_own,
            Some(PersonsOwn {
                uid: 1000,
                home: "/home/ada".to_owned(),
                places: &atomos_programs::SHELL_HOME_PLACES,
                runtime: true,
            })
        );
        assert_eq!(part.program.restart, Restart::Recovering(SHELL_RECOVERY));
        // Handed no descriptor beyond its standard streams: no socket,
        // no file opened for it, no store -- so none is left for it to
        // take (`atomos_syscall::io::take_inherited`), and it connects to
        // the compositor by `WAYLAND_DISPLAY` itself.
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        crate::systemd::install(&mut rootfs, crate::systemd::ID, part)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let file = format!("/etc/systemd/system/{}.service", part.program.name);
        let text = String::from_utf8_lossy(rootfs.read(&file).expect("its unit")).into_owned();
        for handing in [
            "Sockets=",
            "OpenFile=",
            "StandardInput=socket",
            "StandardInput=fd",
            "StandardOutput=fd",
            "FileDescriptorStoreMax=",
        ] {
            assert!(!text.contains(handing), "{handing} in {text}");
        }
        assert_eq!(
            part.bound_to,
            ["atomos-desktop.service", "user-runtime-dir@1000.service"]
        );
        // And after the drawing unit, whose file it reads as it stands,
        // and the person's unit that makes the places it binds, which it
        // wants; the switcher and the close dialog after the bar's point
        // too, which they want, the panel up once its first frame is
        // committed (block barbeside).
        let mut after = vec![
            "atomos-desktop.service",
            "atomos-drawing.service",
            "atomos-session-places-ada.service",
            "user-runtime-dir@1000.service",
        ];
        let mut wants = vec!["atomos-session-places-ada.service"];
        let (kind, patience) = match word {
            "panel" => (Kind::Notify, Some(Patience::Span(PANEL_PATIENCE))),
            "overview" => (Kind::Exec, None),
            _ => {
                after.push(AFTER_THE_BAR);
                wants.push(AFTER_THE_BAR);
                (Kind::Exec, None)
            }
        };
        assert_eq!(
            (part.program.kind, part.program.start_patience),
            (kind, patience),
            "{word}"
        );
        assert_eq!(part.after, after, "{word}");
        assert_eq!(part.wants, wants, "{word}");
        assert_eq!(
            part.program.environment_file.as_deref(),
            Some(super::DRAWING_FILE)
        );
        assert!(!part.program.environment.contains_key("GALLIUM_DRIVER"));
        assert_eq!(part.program.environment["WAYLAND_DISPLAY"], SOCKET);
        assert!(
            session
                .upholds
                .contains(&format!("{}.service", part.program.name)),
            "{:?}",
            session.upholds
        );
    }
    assert_eq!(session.upholds.len(), parts.len() + 1);
    // As the plan writes them, before the account's id is known: the
    // same units, by the same names.
    let planned = shell_units("ada", None);
    assert_eq!(
        planned
            .iter()
            .map(|part| &part.program.name)
            .collect::<Vec<_>>(),
        parts
            .iter()
            .map(|part| &part.program.name)
            .collect::<Vec<_>>()
    );
    assert!(
        planned
            .iter()
            .all(|part| part.program.slice == Slice::Layer)
    );
}

/// Verifies: M22.802. Technique: partition over the shell's parts -- the
/// overview, whose first picture is drawn unseen at its start, and every
/// other. Oracle: measurement 0588: the overview's start without its
/// compiled shaders spends 1.47 times the processor time, and a place
/// another program of the person's may write is a way into it; the
/// other parts keep none, as the compositor keeps none (measurement
/// 0237); the coordinator's ruling of 2027-01-01: its runtime directory,
/// kept past its run, under `/run/private`, no new state directory.
#[test]
fn the_overview_alone_keeps_its_shaders_in_a_place_withheld_from_the_person_s_programs() {
    for part in shell_units("ada", Some(1000)) {
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        crate::systemd::install(&mut rootfs, crate::systemd::ID, &part)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let file = format!("/etc/systemd/system/{}.service", part.program.name);
        let text = String::from_utf8_lossy(rootfs.read(&file).expect("its unit")).into_owned();
        let directories = &part.program.directories;
        if part.program.start == [atomos_programs::SHELL.path, "overview"] {
            // In its own runtime directory, kept past each run, withheld.
            assert_eq!(
                directories.runtime,
                [part.program.name.as_str(), "atomos-overview-shaders-ada"]
            );
            assert_eq!(directories.runtime_preserved, Preserved::Yes);
            assert!(directories.alone.runtime && directories.alone.withheld);
            assert_eq!(directories.state.len(), 0, "{directories:?}");
            assert_eq!(
                part.program.environment["MESA_SHADER_CACHE_DIR"],
                "/run/atomos-overview-shaders-ada"
            );
            assert_eq!(
                part.program.environment["MESA_SHADER_CACHE_MAX_SIZE"],
                "16M"
            );
            for said in [
                "User=ada\n",
                "DynamicUser=yes\n",
                "RuntimeDirectory=atomos-shell-overview atomos-overview-shaders-ada\n",
                "RuntimeDirectoryMode=0700\n",
                "RuntimeDirectoryPreserve=yes\n",
            ] {
                assert!(text.contains(said), "{said} in {text}");
            }
            assert!(!text.contains("StateDirectory="), "{text}");
        } else {
            assert_eq!(directories.runtime_preserved, Preserved::No);
            assert!(!directories.alone.withheld, "{directories:?}");
            for unsaid in [
                "MESA_SHADER_CACHE",
                "DynamicUser=",
                "StateDirectory=",
                "RuntimeDirectoryPreserve=",
            ] {
                assert!(!text.contains(unsaid), "{unsaid} in {text}");
            }
        }
    }
    assert!(
        atomos_programs::SHELL_PARTS.contains(&"overview"),
        "{:?}",
        atomos_programs::SHELL_PARTS
    );
}

/// Verifies: M22.802, two persons in one boot: the overview of the second
/// person's session keeps its shaders in a runtime directory of its own,
/// which systemd makes and gives to that person alone, and Mesa is told it
/// alone -- what the first person's overview compiled is never named to the
/// second's, nor given to the second's account by systemd. Technique:
/// example (two persons, a name that begins another's). Oracle: the
/// coordinator's ruling of 2027-01-01 (compiled shaders run on the next
/// person's graphics unasked); systemd.exec(5), `RuntimeDirectory=`: the
/// directories a unit names are the ones it makes and gives to its user.
#[test]
fn a_second_person_s_overview_is_given_nothing_of_the_first_s_shaders() {
    let kept = |person: &str| {
        let parts = shell_units(person, Some(1000));
        let overview = parts
            .iter()
            .find(|part| part.program.start == [atomos_programs::SHELL.path, "overview"])
            .expect("the overview's unit");
        let directories = &overview.program.directories;
        assert_eq!(directories.runtime_preserved, Preserved::Yes);
        (
            directories.runtime.clone(),
            overview.program.environment["MESA_SHADER_CACHE_DIR"].clone(),
        )
    };
    let (ada, adam, bob) = (kept("ada"), kept("adam"), kept("bob"));
    assert_eq!(ada.0[1], "atomos-overview-shaders-ada");
    assert_eq!(bob.1, "/run/atomos-overview-shaders-bob");
    for (first, second) in [(&ada, &bob), (&ada, &adam), (&adam, &ada)] {
        // The first's own directory is none the second's unit names.
        assert!(!second.0.contains(&first.0[1]), "{second:?}");
        assert!(
            !second.1.starts_with(&format!("{}/", first.1)) && second.1 != first.1,
            "{second:?} in {first:?}"
        );
    }
}

/// Verifies: REQ-COMPOSITOR-24. Technique: partition (the person's
/// session, as the plan writes it and with the account's id; the login
/// screen's). Oracle: the ruling of 2026-12-29 on F-14 -- the walls kept
/// whole, `/proc/stat` opened for the compositor by its manager.
#[test]
fn every_unit_the_compositor_serves_clients_in_is_handed_the_processors_times() {
    for service in [
        unit("ada", Some(1000)),
        unit("ada", None),
        greeter_session(),
    ] {
        assert_eq!(service.program.proc_reads, ["/proc/stat"]);
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        crate::systemd::install(&mut rootfs, crate::systemd::ID, &service).expect("installed");
        let file = format!("/etc/systemd/system/{}.service", service.program.name);
        let text = String::from_utf8_lossy(rootfs.read(&file).expect("its unit")).into_owned();
        for line in ["OpenFile=/proc/stat:processors:read-only", "ProcSubset=pid"] {
            assert!(text.lines().any(|said| said == line), "{line}:\n{text}");
        }
    }
}

/// Verifies: M22.634. Technique: partition. Oracle: specification,
/// `systemd.service(5)` (`WatchdogSec=` watches a unit of
/// `Type=notify` whose main process notifies). A hung compositor of a
/// person's session is found by systemd's watchdog as the kiosk's is --
/// one program, one loop, one time (`compositor_watchdog_span`) -- and its
/// unit's own restart policy acts on it.
#[test]
fn the_session_s_compositor_is_watched_as_the_kiosk_s_is() {
    let session = unit("ada", Some(1000));
    assert_eq!(session.program.kind, Kind::Notify);
    assert_eq!(session.program.watchdog.as_deref(), Some("10s"));
    assert_eq!(session.program.restart, Restart::Always);
    // As the plan writes it, before the account's id is known: watched
    // alike.
    assert_eq!(unit("ada", None).program.watchdog, session.program.watchdog);
}

/// Verifies: D-20261224-1413-13 (copied text stays after its program
/// is closed, held in memory) and decision 0303, item 6 (the history's
/// role granted by its unit). Technique: specification-based, the unit
/// as written with and without the account's id. Oracle: the one name
/// and slice atomos-peer writes, which the compositor grants by, and the
/// decision's "held in memory".
#[test]
fn the_clipboard_history_is_a_unit_of_the_person_s_session_whose_memory_never_leaves_it() {
    let session = unit("ada", Some(1000));
    let history = clipboard_history_unit("ada", Some(1000));
    assert_eq!(
        format!("{}.service", history.program.name),
        atomos_peer::unit::session_program("atomos-clipboard-history")
    );
    assert!(
        session
            .upholds
            .contains(&"atomos-clipboard-history.service".to_owned())
    );
    assert_eq!(
        history.program.start,
        [atomos_programs::CLIPBOARD_HISTORY.path]
    );
    assert_eq!(history.program.user, User::Fixed("ada".to_owned()));
    assert_eq!(history.program.slice, Slice::Session(1000));
    assert_eq!(history.program.restart, Restart::Recovering(SHELL_RECOVERY));
    assert_eq!(
        history.bound_to,
        ["atomos-desktop.service", "user-runtime-dir@1000.service"]
    );
    // Started after the bar's first frame (block barbeside).
    assert_eq!(
        history.after,
        [
            "atomos-desktop.service",
            "user-runtime-dir@1000.service",
            AFTER_THE_BAR
        ]
    );
    assert_eq!(history.wants, [AFTER_THE_BAR]);
    assert_eq!(history.program.environment["WAYLAND_DISPLAY"], SOCKET);
    // Told the session's environment, and nothing else.
    let told: std::collections::BTreeMap<_, _> = super::session_environment()
        .variables()
        .into_iter()
        .collect();
    assert_eq!(history.program.environment, told);
    // No swap, no compressed swap, no core: what it holds stays in
    // memory.
    assert!(history.program.limits.unswapped);
    // It draws nothing and reads none of the person's places.
    assert_eq!(history.program.devices, []);
    assert_eq!(history.program.persons_own, None);
    assert_eq!(history.program.environment_file, None);
    // As the plan writes it, before the account's id is known.
    let planned = clipboard_history_unit("ada", None);
    assert_eq!(planned.program.name, history.program.name);
    assert_eq!(planned.program.slice, Slice::Layer);
}

/// Verifies: R22.45, M22.838. Technique: partition. Oracle: specification.
///
/// The top bar first (block barbeside, speed-r1-1), the point as written,
/// by `systemd.unit(5)` and the block's form: reached after the panel's
/// start, stopped with the session, with no
/// patience of its own -- the panel's start bound is the wait's --; the
/// parts that start after the bar are those that want it, the overview not
/// among them (the owner, 2026-12-29).
#[test]
fn the_point_after_the_bar_waits_for_the_panel_within_the_session() {
    let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
    bar_point(&mut rootfs).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let file = format!("/etc/systemd/system/{AFTER_THE_BAR}");
    let text = String::from_utf8_lossy(rootfs.read(&file).expect("its unit")).into_owned();
    let directives: Vec<&str> = text
        .lines()
        .filter(|line| !line.starts_with('#') && line.contains('='))
        .skip(1)
        .collect();
    assert_eq!(
        directives,
        [
            "BindsTo=atomos-desktop.service",
            "After=atomos-desktop.service atomos-shell-panel.service",
        ]
    );
    let waiting: Vec<String> = shell_units("ada", Some(1000))
        .into_iter()
        .chain([clipboard_history_unit("ada", Some(1000))])
        .filter(|part| part.wants.iter().any(|wanted| wanted == AFTER_THE_BAR))
        .map(|part| part.program.name.clone())
        .collect();
    assert_eq!(
        waiting,
        [
            "atomos-shell-switcher",
            "atomos-shell-close-dialog",
            "atomos-clipboard-history"
        ]
    );
    // The plan of the session's step says the point among what it writes.
    let planned = super::opened_step("ada", atomos_config::error::Location { line: 1, column: 1 });
    assert!(
        planned
            .writes
            .as_ref()
            .is_some_and(|places| places.holds(file.trim_start_matches('/'))),
        "{:?}",
        planned.writes
    );
}

/// Verifies: REQ-SEC-19. Technique: partition. Oracle: specification.
#[test]
fn a_desktop_entry_it_writes_is_the_one_writer_s_or_refused() {
    let written = alarms_entry().expect("the alarms' entry");
    let read = atomos_desktop_entry::entry::read(&written).expect("an entry");
    assert_eq!(
        read.key_file()
            .value("Desktop Entry", "Implements")
            .map(Value::raw),
        Some("de.ts13.atomos.DesktopShell.LiveItems1;")
    );
    for refused in [
        entry_of(&[("Name", Value::from_string("a\u{7}"))]),
        entry_of(&[("Na=me", Value::from_string("a"))]),
    ] {
        assert!(
            matches!(&refused, Err(Error::Unsupported { problem, .. })
                if problem.starts_with("a desktop entry it cannot write")),
            "{refused:?}"
        );
    }
    assert_eq!(
        Value::from_string("a\u{7}"),
        Err(Unwritable::Control('\u{7}'))
    );
}

/// Verifies: R22.63. Technique: partition. Oracle: specification -- the
/// session's units write their files alone, so that no target starts
/// an app.
#[test]
fn the_session_s_target_starts_the_graphical_session_and_no_app() {
    let units = units(&atomos_programs::desktop()).expect("every app's ID");
    let [session, rest @ ..] = units.as_slice() else {
        panic!("{units:?}");
    };
    let apps: Vec<&Unit> = rest
        .iter()
        .filter(|unit| matches!(unit, Unit::App { .. }))
        .collect();
    // The target the compositor is told to start.
    assert_eq!(session.file(), format!("{UNITS}.target"));
    assert!(
        unit("ada", Some(1000))
            .program
            .start
            .windows(2)
            .any(|told| told == ["--session-target".to_owned(), session.file()])
    );
    assert_eq!(apps.len(), super::apps(&atomos_programs::desktop()).len());
    // What the session's units write is each one's file and, an app's,
    // its profile (Q-591) alone: no link has a target start any of them,
    // so the session starts the graphical session it binds, and with it
    // the infrastructure's services alone; each app is started when it is
    // used.
    assert_eq!(
        units
            .iter()
            .flat_map(person::written_by)
            .collect::<Vec<_>>(),
        units
            .iter()
            .flat_map(|unit| {
                let profile = match unit {
                    Unit::App { profile, .. } => Some(Place::path(profile.place())),
                    _ => None,
                };
                std::iter::once(Place::path(format!(
                    "{}/{}",
                    person::DIRECTORY,
                    unit.file()
                )))
                .chain(profile)
            })
            .collect::<Vec<_>>()
    );
}

/// Requirement: wherever the Console is carried, its host-spawn
/// service is too, with a unit of the person's service manager that
/// the bus starts it by and the Console holds its owner to (roadmap
/// M22.24, R22.35). Technique: the units the session writes, against
/// the table's facts of the host. Oracle: the host's program, place and
/// name on the bus as the table declares them, and the name the
/// activation file the host's crate carries asks systemd for.
#[test]
fn the_console_s_host_is_a_unit_of_the_person_s_wherever_the_console_is() {
    let host = &atomos_programs::CONSOLE_HOST;
    assert!(atomos_programs::CONSOLE.needs.contains(&host));
    assert!(atomos_programs::desktop().contains(&host));
    let units = units(&atomos_programs::desktop()).expect("every app's ID");
    let spawn: Vec<&Unit> = units
        .iter()
        .filter(|unit| matches!(unit, Unit::HostSpawn { .. }))
        .collect();
    assert_eq!(spawn, [&super::console_host_unit()]);
    let Unit::HostSpawn {
        name,
        bus_name,
        program,
        ..
    } = super::console_host_unit()
    else {
        panic!("the host's unit is a host-spawn service's");
    };
    assert_eq!(
        (name.as_str(), Some(bus_name.as_str()), program.path),
        (
            host.name,
            host.identifier
                .map(atomos_namespace::ReverseDomainName::word),
            host.path
        )
    );
    assert_eq!(
        super::console_host_unit().file(),
        "atomos-console-host.service"
    );
}

/// The highest exposure `systemd-analyze security` may score the
/// Console's host's unit, in tenths: 5.7, which it scored on 2026-12-21
/// (systemd 257) as a system unit -- the person's manager's scope cannot
/// be read below another root -- which differs from a person's unit in
/// one default alone, `KeyringMode`, which the unit sets.
const HOST_SPAWN_EXPOSURE: u32 = 57;

/// Requirement: the Console's host-spawn service is confined under the
/// ceiling its unit was measured at (roadmap M22.24: 5.7). Technique:
/// the unit as the session writes it, scored. Oracle: `systemd-analyze
/// security`, systemd's own exposure score, against
/// [`HOST_SPAWN_EXPOSURE`].
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_the_console_s_host_under_its_ceiling() {
    let unit = super::console_host_unit();
    let environment = super::session_environment();
    let text = unit.render("ada", &environment).expect("it says itself");
    let score = crate::systemd::tests::scored(&unit.file(), &text);
    eprintln!("{}: {score}", unit.file());
    assert!(
        score <= HOST_SPAWN_EXPOSURE,
        "{}: {score} over {HOST_SPAWN_EXPOSURE}",
        unit.file()
    );
}

/// The scan service's step, which the plan carries where the Desktop
/// root takes the service (decision 0224), run on an empty image: its
/// package installed by a stand-in index, and what the step lays itself.
mod scanning {
    use atomos_config::error::Location;
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy;
    use atomos_modulekit::packages::{Chosen, Packages, Variant};
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox, Wanted};
    use atomos_modulekit::sources::Sources;
    use atomos_modulekit::written::Written;

    use super::super::{Desktop, SCAN_PACKAGES, SCAN_SERVICE, scans_step};

    /// A sandbox whose runs are nothing, its index the stand-in's.
    struct Installing;

    impl Sandbox for Installing {
        fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
            Ok(())
        }

        fn packages(&self) -> Option<&dyn Packages> {
            Some(&Index)
        }
    }

    /// An index that chooses every package named, and lays the release
    /// apt reads first.
    struct Index;

    impl Packages for Index {
        fn root(&self, _: Variant) -> Result<atomos_modulekit::packages::Root, Refusal> {
            Ok(atomos_modulekit::packages::Root {
                essential: vec![package("base-files")],
                rest: Vec::new(),
            })
        }

        fn resolve(&self, _: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
            Ok(vec![names.iter().map(|name| package(name)).collect()])
        }

        fn extract(&self, image: &mut Rootfs, _: &[Chosen]) -> Result<Vec<String>, Refusal> {
            image
                .write(
                    "/usr/lib/os-release",
                    b"ID=debian\nVERSION_CODENAME=trixie\n",
                    0o644,
                )
                .expect("written");
            Ok(vec!["usr/lib/os-release".to_owned()])
        }
    }

    /// The package `name`, as the stand-in index chooses every one.
    fn package(name: &str) -> Chosen {
        let file = format!("{name}_1_amd64.deb");
        Chosen {
            name: name.to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
            file: Wanted {
                path: format!("debian/pool/main/{file}"),
                file,
                size: 0,
            },
        }
    }

    /// The text of the image's file at `path`.
    fn text(image: &Rootfs, path: &str) -> String {
        String::from_utf8(
            image
                .read(path)
                .unwrap_or_else(|| panic!("{path}"))
                .to_vec(),
        )
        .expect("text")
    }

    /// Requirement: the scan service is laid with an account of its
    /// own, no login and no home; its unit started by its socket alone,
    /// as a notifying service handed the socket, under its memory and
    /// thread bounds, reaching the local networks and the multicast DNS
    /// groups alone over IP, with no capability and no device; its
    /// socket a stream everyone may connect to (decision 0224, SC-5,
    /// SC-18, roadmap M22.96). Technique: one case, the step as the
    /// plan carries it. Oracle: systemd.service(5), systemd.socket(5)
    /// and systemd.resource-control(5); the service's own lists
    /// (`atomos_scand::found`) and its count of its threads.
    #[test]
    fn the_scan_service_s_step_lays_its_account_its_unit_and_its_socket() {
        let step = scans_step("ada", Location { line: 1, column: 1 });
        assert_eq!(step.inputs.get("person").map(String::as_str), Some("ada"));
        assert_eq!(step.installs, SCAN_PACKAGES);
        let mut image = Rootfs::new();
        Desktop
            .run(
                &step,
                &mut Build {
                    image: &mut image,
                    sources: &Sources::new("/nonexistent"),
                    sandbox: &Installing,
                    written: &Written::default(),
                },
            )
            .unwrap_or_else(|error| panic!("laid: {}", atomos_error::said(&error)));
        // Its account, which owns the keys a person confirmed: no home
        // and no login, a service's account (section 12b).
        let uid = crate::account::uid(&image, SCAN_SERVICE).expect("its account");
        let passwd = text(&image, "/etc/passwd");
        let account = passwd
            .lines()
            .find(|line| line.starts_with(&format!("{SCAN_SERVICE}:x:{uid}:")))
            .unwrap_or_else(|| panic!("{passwd}"));
        assert!(
            account.ends_with(":/nonexistent:/usr/sbin/nologin"),
            "{account}"
        );
        let unit = text(&image, "/etc/systemd/system/atomos-scand.service");
        let allowed = atomos_scand::found::LOCAL_NETWORKS
            .iter()
            .map(ToString::to_string)
            .chain(
                atomos_scand::found::MDNS_GROUPS
                    .iter()
                    .map(ToString::to_string),
            )
            .collect::<Vec<_>>()
            .join(" ");
        for line in [
            "Requires=atomos-scand.socket\n".to_owned(),
            "After=atomos-scand.socket\n".to_owned(),
            // A workload, as every service not declared in the base is
            // (decision 0152), with a share of the processors of its own,
            // killed for the machine's memory first.
            "Type=notify\nSlice=workload.slice\nCPUWeight=100\nOOMScoreAdjust=500\n\
             StandardInput=socket\n\
             StandardOutput=journal\nStandardError=journal\n"
                .to_owned(),
            "ExecStart=/usr/lib/atomos/atomos-scand\n".to_owned(),
            "Restart=on-failure\n".to_owned(),
            "User=atomos-scand\nGroup=atomos-scand\n".to_owned(),
            "StateDirectory=atomos-scand\n".to_owned(),
            // SC-5's 48 MiB and room above it; the service's own count
            // of its threads, `serving::MOST_THREADS = 1 + 2 *
            // MOST_CONNECTIONS + INSTANCES_KEPT`: one that accepts, two
            // for each of its sixteen connections at most, and one that
            // stops a job for each of the 64 scanners a browse keeps at
            // most -- twice that, for the threads counted out whose
            // exit the kernel has not seen yet.
            "MemoryMax=64M\nTasksMax=194\n".to_owned(),
            format!("IPAddressDeny=any\nIPAddressAllow={allowed}\n"),
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n".to_owned(),
            "CapabilityBoundingSet=\n".to_owned(),
            "PrivateDevices=yes\n".to_owned(),
            "NoNewPrivileges=yes\n".to_owned(),
            "SystemCallFilter=@system-service memfd_secret\n".to_owned(),
        ] {
            assert!(unit.contains(&line), "{line:?} in {unit}");
        }
        // The machine's own network namespace, whose cards the networks
        // are on; no ambient capability; nothing that wants it.
        for absent in ["PrivateNetwork=", "AmbientCapabilities=", "[Install]"] {
            assert!(!unit.contains(absent), "{absent:?} in {unit}");
        }
        let socket = text(&image, "/etc/systemd/system/atomos-scand.socket");
        assert!(
            socket.contains(
                "[Socket]\nListenStream=/run/atomos-scand/de.ts13.atomos.Scanner\n\
                 SocketMode=0666\nDirectoryMode=0755\nAccept=no\n\n[Install]\n\
                 WantedBy=sockets.target\n"
            ),
            "{socket}"
        );
        assert!(image.exists("/etc/systemd/system/sockets.target.wants/atomos-scand.socket"));
        // Its socket starts it, and no target: no link names the service.
        let wanting: Vec<&String> = image
            .entries()
            .keys()
            .filter(|path| path.ends_with("/atomos-scand.service"))
            .collect();
        assert_eq!(wanting, ["etc/systemd/system/atomos-scand.service"]);
    }
}

#[test]
fn the_session_manager_holds_its_name_before_the_session_starts_in_the_person_s_slice() {
    // Requirement (decision 0209, M22.94; GTK asks for the session
    // manager once, as an app starts up): ready once its name is held,
    // the session's unit ordered after it; the person's program in
    // their session slice (the owner, 2026-12-23 07:20), ending with
    // their runtime directory.
    let service = session_manager("ada", Some(1000));
    assert_eq!(service.program.kind, Kind::Notify);
    assert_eq!(service.before, [format!("{SESSION}.service")]);
    assert_eq!(service.activation.at_boot, None);
    assert_eq!(
        service.activation.wanted_by(),
        [format!("{SESSION}.service")]
    );
    assert_eq!(
        service.activation.reasons(),
        ["the session's apps ask for its name as they start up"]
    );
    assert_eq!(service.program.user, User::Fixed("ada".to_owned()));
    assert_eq!(service.program.slice, Slice::Session(1000));
    assert_eq!(service.bound_to, ["user-runtime-dir@1000.service"]);
    assert_eq!(
        service.after,
        ["user-runtime-dir@1000.service", "user@1000.service"]
    );
    assert_eq!(service.wants, ["user@1000.service"]);
    assert_eq!(
        service.program.start,
        [atomos_programs::SESSION_MANAGER.path]
    );
}

/// Verifies: decision 0219, point 3 (the person's apps, units of their own
/// service manager), as long as a part of the session runs under that
/// manager. Technique: specification-based, the file as the image is given
/// it. Oracle: the one list every unit of the session is told,
/// `session_environment`, variable by variable -- the media's ranks among
/// it, which no file of the media module's says beside it.
#[test]
fn the_person_s_manager_is_told_the_session_s_environment_and_nothing_else() {
    let laid = files(&[]);
    let file = laid
        .iter()
        .find(|file| file.path == ENVIRONMENT)
        .expect("the manager's environment laid");
    let read: Vec<(String, String)> = file
        .contents
        .lines()
        .map(|line| {
            let (name, value) = line.split_once('=').expect("a variable and its value");
            (name.to_owned(), value.to_owned())
        })
        .collect();
    let told: Vec<(String, String)> = super::session_environment()
        .variables()
        .into_iter()
        .map(|(variable, value)| (variable.word().to_owned(), value))
        .collect();
    assert_eq!(read, told);
    assert!(
        told.iter()
            .any(|(name, _)| name == "GST_PLUGIN_FEATURE_RANK"),
        "the media's ranks among it: {told:?}"
    );
    assert!(
        laid.iter()
            .all(|file| !file.path.starts_with("/etc/environment.d/") || file.path == ENVIRONMENT),
        "one file of the manager's environment"
    );
}

/// Requirement: a session whose compositor hangs before it serves ends
/// at the consoles within a few minutes, and a start that is only slow
/// still comes (the coordinator's brief sessionhang, decision 0269):
/// each service of the desktop systemd waits to hear is up and starts
/// again is tried [`TRIED`] -- its unit ending each start at its
/// timeout, refusing the start after its tries, and the session's
/// failure putting the consoles on the screen. Technique: one case per
/// such service, and the boundaries of the tries against the
/// measurement. Oracle: measurement 0477 (the slowest of 1,933
/// starts, 2.32 s) and the units as written, read by
/// systemd.service(5) and systemd.unit(5).
#[test]
fn each_service_of_the_desktop_that_says_it_is_up_is_given_up_after_its_tries() {
    use std::time::Duration;

    use atomos_program_manifest::{Patience, Tries};

    use super::{CONSOLES_UNIT, SESSION_STOPPED, TRIED, greeter_session, scan_service};

    let session = unit("ada", Some(1000));
    assert_eq!(session.on_failure, [CONSOLES_UNIT]);
    assert_eq!(greeter_session().on_failure, [CONSOLES_UNIT]);
    for (service, stop, window) in [
        (session, "15s", "385s"),
        (session_manager("ada", Some(1000)), "5s", "235s"),
        (greeter_session(), "15s", "385s"),
        (scan_service(), "5s", "235s"),
    ] {
        let name = service.program.name.clone();
        assert_eq!(
            service.program.start_patience,
            Some(Patience::Tried(TRIED)),
            "{name}"
        );
        let mut image = atomos_modulekit::rootfs::Rootfs::new();
        crate::systemd::install(&mut image, super::ID, &service)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        let written = image
            .read(&format!("/etc/systemd/system/{name}.service"))
            .map_or_else(|| panic!("{name}'s unit"), String::from_utf8_lossy);
        for line in [
            "TimeoutStartSec=30s".to_owned(),
            "TimeoutStartFailureMode=kill".to_owned(),
            format!("TimeoutStopSec={stop}"),
            format!("StartLimitIntervalSec={window}"),
            "StartLimitBurst=5".to_owned(),
        ] {
            assert_eq!(
                written.lines().filter(|written| *written == line).count(),
                1,
                "{line} in {name}:\n{written}"
            );
        }
    }
    // Within a few minutes: every try, its stop waits and the time
    // after it, seven at most; the session's stop longer than its
    // compositor's own, 10.2 s at most; each a start ten times the
    // slowest measured at least.
    let Tries { each, count } = TRIED;
    let window = TRIED.window(SESSION_STOPPED.bound());
    assert!(window <= Duration::from_secs(420), "{window:?}");
    assert!(
        SESSION_STOPPED.bound() >= Duration::from_millis(10_200),
        "{SESSION_STOPPED:?}"
    );
    assert!(each >= Duration::from_millis(23_200), "{TRIED:?}");
    assert!(count > 1, "{TRIED:?}");
}
