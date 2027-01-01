// SPDX-License-Identifier: Apache-2.0

//! The media stack (decision 0220): the one sound stack where a person's
//! programs make sound, run for each person as units of the system's
//! manager in the person's session slice (D-20261223-0822), and GStreamer with
//! a desktop session, the codecs under patent pools among it.
//!
//! What is written and asked for, run against an in-memory image with a
//! stand-in for the sandbox. Whether sound plays and records under the
//! confinement systemd applied is the QEMU test's to ask of a booted
//! machine with a sound card; that systemd scores each unit under its
//! ceiling is the oracle's (`hardened.rs`).

mod common;

use atomos_config::media::{
    ALLOWED_RATES, CLOCK_DROP_IN, DEFAULT_QUANTUM, GRAPH_RATE, SILENCE_DROP_IN, SUSPENDED_AFTER,
};
use atomos_engine::plan::{self, Auxiliary};
use atomos_modules::media::{
    BLUETOOTH, FEATURES_DROP_IN, FRAMEWORK, NEVER_PLAYED_BY, SOUND, SOUND_PROGRAMS,
    WITHOUT_PERMISSION_STORE, decoder_ranks, packages, sound_units, turned_off, wireplumber,
};

use common::files::text;
use common::sandboxes::Recording;

/// The units of the sound stack of the person `ada`, as the image holds
/// them: each of the system's manager, named alike with Bluetooth or
/// without.
fn sound_unit_files(uid: u32) -> Vec<String> {
    sound_units("ada", uid, false)
        .iter()
        .map(|unit| format!("/etc/systemd/system/{}.service", unit.program.name))
        .collect()
}

/// The user ID `ada` has on a machine of `source`: her entry's own.
fn ada(source: &str) -> u32 {
    let config = common::on("", source);
    let ada = config
        .users
        .iter()
        .find(|user| user.name.value == "ada")
        .expect("ada is a person of the machine");
    atomos_config::accounts::id(ada)
}

/// A person, and a desktop session for her.
const DESKTOP: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
                       desktop:\n  users: [ada]\n";

/// What the build asked apt for, and the tree it wrote, for a machine of a
/// project whose blocks are `blocks`.
fn asked_and_written(
    blocks: &str,
    source: &str,
) -> (atomos_modulekit::rootfs::Rootfs, Vec<String>) {
    let sandbox = Recording::default();
    let image = common::build_on(blocks, source, &sandbox);
    (image, sandbox.installed())
}

/// The media module's steps for the machine.
fn steps(blocks: &str, source: &str) -> Vec<atomos_modulekit::step::Step> {
    let registry = atomos_modules::registry().expect("it registers");
    let plan =
        plan::derive(&common::on(blocks, source), &registry, &Auxiliary::new()).expect("a plan");
    plan.steps
        .into_iter()
        .filter(|planned| planned.module == atomos_modules::media::ID)
        .map(|planned| planned.step)
        .collect()
}

#[test]
fn a_machine_that_makes_no_sound_carries_no_media_stack() {
    let (image, asked) = asked_and_written("", "");
    assert_eq!(steps("", "").len(), 0);
    for name in SOUND.iter().chain(FRAMEWORK) {
        assert!(!asked.iter().any(|word| word == name), "{name}: {asked:?}");
    }
    assert!(!image.exists(FEATURES_DROP_IN));
    let sounding: Vec<&String> = image
        .entries()
        .keys()
        .filter(|path| {
            SOUND_PROGRAMS.iter().any(|sound| {
                let stem = sound.service.word().trim_end_matches(".service");
                path.starts_with(&format!("etc/systemd/system/{stem}@"))
            })
        })
        .collect();
    assert_eq!(sounding, Vec::<&String>::new());
}

#[test]
fn a_sound_card_brings_the_sound_stack_and_no_media_framework() {
    let (_, asked) = asked_and_written("", "hardware: [audio]\n");
    for name in SOUND {
        assert!(asked.iter().any(|word| word == name), "{name}: {asked:?}");
    }
    for name in FRAMEWORK {
        assert!(!asked.iter().any(|word| word == name), "{name}: {asked:?}");
    }
    let [step] = steps("", "hardware: [audio]\n")
        .try_into()
        .expect("one step");
    assert_eq!(
        step.summary,
        "Install the sound stack, and run the sound services for each person"
    );
    assert_eq!(
        step.installs,
        ["pipewire", "wireplumber", "pipewire-pulse", "pipewire-alsa"]
    );
    // No person declared: the stack is there, and runs for nobody.
    assert_eq!(step.inputs.get("persons").map(String::as_str), Some(""));
    // A person declared: the stack runs for her.
    let source = "hardware: [audio]\nusers:\n  - name: ada\n    service: false\n";
    let (image, _) = asked_and_written("", source);
    let uid = ada(source);
    for file in sound_unit_files(uid) {
        assert!(image.exists(&file), "{file}");
    }
    let [step] = steps("", source).try_into().expect("one step");
    assert_eq!(
        step.inputs.get("persons").map(String::as_str),
        Some(format!("ada:{uid}").as_str())
    );
}

/// Verifies: REQ-SOUND-1, REQ-SOUND-3. Technique: partition. Oracle: specification.
#[test]
fn the_graph_s_clock_and_its_silence_are_set_wherever_there_is_sound() {
    // No sound, no clock and no silence.
    let (image, _) = asked_and_written("", "");
    assert!(!image.exists(CLOCK_DROP_IN) && !image.exists(SILENCE_DROP_IN));
    for blocks in ["hardware: [audio]\n", DESKTOP] {
        let (image, _) = asked_and_written("", blocks);
        // PipeWire's: the graph at 48 kHz, cards opened at that rate alone,
        // 1024 frames where no client asks -- merged into its own
        // `context.properties`, no section overridden.
        let clock = text(&image, CLOCK_DROP_IN);
        assert!(
            clock.starts_with("# Written by atomos: the sound graph's clock"),
            "{clock}"
        );
        assert!(
            clock.ends_with(
                "context.properties = {\n    \
                 # The graph's one rate: a stream at another is resampled (measurement 0447).\n    \
                 default.clock.rate          = 48000\n    \
                 # Every card opened at the graph's rate alone, never following a stream's.\n    \
                 default.clock.allowed-rates = [ 48000 ]\n    \
                 # Where no client asks for another: at most some 47 cycles a second.\n    \
                 default.clock.quantum       = 1024\n}\n"
            ),
            "{clock}"
        );
        assert_eq!(
            (GRAPH_RATE, ALLOWED_RATES, DEFAULT_QUANTUM),
            (48_000, [48_000], 1024)
        );
        // WirePlumber's: every card's node suspended after 5 s of silence,
        // appended to WirePlumber's own rules.
        let silence = text(&image, SILENCE_DROP_IN);
        assert!(
            silence.ends_with(
                "monitor.alsa.rules = [\n  {\n    \
                 # Every card's node suspended after its seconds of silence, its stream\n    \
                 # closed, so that nothing wakes for silence (measurement 0447).\n    \
                 matches = [ { node.name = \"~alsa_.*\" } ]\n    \
                 actions = { update-props = { session.suspend-timeout-seconds = 5 } }\n  \
                 }\n]\n"
            ),
            "{silence}"
        );
        assert_eq!(SUSPENDED_AFTER, 5);
        assert!(!silence.contains("override."), "{silence}");
    }
}

#[test]
fn the_step_says_the_line_that_brought_it() {
    // The sound card's own line, not the first piece of hardware's.
    let [step] = steps("", "hardware:\n  - intel_graphics\n  - audio\n")
        .try_into()
        .expect("one step");
    let declared = step.declared.expect("declared");
    assert_eq!(
        (
            declared.field.as_str(),
            declared.at.line,
            declared.at.column
        ),
        ("hardware", 3, 5)
    );
    // A desktop session's, where there is one.
    let [step] = steps("", &format!("hardware: [audio]\n{DESKTOP}"))
        .try_into()
        .expect("one step");
    let declared = step.declared.expect("declared");
    assert_eq!((declared.field.as_str(), declared.at.line), ("desktop", 7));
}

#[test]
fn a_desktop_session_takes_gstreamer_with_the_codecs_under_patent_pools() {
    // D-20261229-1147-10: every image carries what its hardware support
    // needs, GStreamer's bad, ugly and libav sets among it.
    let (_, asked) = asked_and_written("", DESKTOP);
    for name in SOUND.iter().chain(FRAMEWORK).chain(&[
        "gstreamer1.0-plugins-bad",
        "gstreamer1.0-plugins-ugly",
        "gstreamer1.0-libav",
    ]) {
        assert!(asked.iter().any(|word| word == name), "{name}: {asked:?}");
    }
    let [step] = steps("", DESKTOP).try_into().expect("one step");
    assert_eq!(
        step.summary,
        "Install the sound stack and GStreamer, and run the sound services for each person"
    );
    assert_eq!(step.installs, packages(true));
}

#[test]
fn a_desktop_session_never_autoplugs_the_decoders_r22_18_refuses() {
    // Requirement R22.18: every player's choice ranks each refused decoder
    // NONE. Technique: the one value the session's environment carries,
    // read back. Oracle: GStreamer's `GST_PLUGIN_FEATURE_RANK` grammar,
    // `<feature>:<rank>` separated by commas.
    assert_eq!(
        decoder_ranks(),
        "vp8dec:NONE,vp9dec:NONE,openh264dec:NONE,libde265dec:NONE"
    );
    assert_eq!(NEVER_PLAYED_BY.len(), 4);
    // Told to every program of the session by its unit: a shell's part
    // here, the session's one list.
    let image = common::build(DESKTOP, &Recording::default());
    let panel = text(&image, "/etc/systemd/system/atomos-shell-panel.service");
    assert!(
        panel.contains(&format!(
            "\nEnvironment=GST_PLUGIN_FEATURE_RANK={}\n",
            decoder_ranks()
        )),
        "{panel}"
    );
}

/// What WirePlumber is told of the image (decision table: a sound card
/// alone, a sound card with Bluetooth, a desktop session without either;
/// oracle: decision 0274's one permission service, which leaves the
/// portal's store to no image, and the drivers' Bluetooth plugin, laid with
/// a sound card and Bluetooth both): the portal's permission store and its
/// script off on every machine, Bluetooth off where no plugin of
/// PipeWire's is laid; the file read back as WirePlumber's syntax writes it.
#[test]
fn wireplumber_is_told_what_the_image_has() {
    let all_off = "wireplumber.profiles = {\n  main = {\n    \
                   support.portal-permissionstore = disabled\n    \
                   script.client.access-portal = disabled\n    \
                   hardware.bluetooth = disabled\n  }\n}\n";
    let bluetooth_on = "wireplumber.profiles = {\n  main = {\n    \
                        support.portal-permissionstore = disabled\n    \
                        script.client.access-portal = disabled\n  }\n}\n";
    for (source, written, input) in [
        (
            "hardware: [audio]\n",
            all_off,
            "support.portal-permissionstore script.client.access-portal hardware.bluetooth",
        ),
        (
            "hardware: [audio, bluetooth]\n",
            bluetooth_on,
            "support.portal-permissionstore script.client.access-portal",
        ),
        (
            DESKTOP,
            all_off,
            "support.portal-permissionstore script.client.access-portal hardware.bluetooth",
        ),
    ] {
        let (image, _) = asked_and_written("", source);
        let said = text(&image, FEATURES_DROP_IN);
        let lines: Vec<&str> = said.lines().filter(|line| !line.starts_with('#')).collect();
        let setting = format!("{}\n", lines.join("\n"));
        assert_eq!(setting, written, "{source:?}");
        let [step] = steps("", source).try_into().expect("one step");
        assert_eq!(
            step.inputs.get("wireplumber-off").map(String::as_str),
            Some(input),
            "{source:?}"
        );
    }
    assert_eq!(turned_off(true), WITHOUT_PERMISSION_STORE);
    assert_eq!(turned_off(false).last(), Some(&BLUETOOTH));
    assert_eq!(
        wireplumber(&[]),
        "wireplumber.profiles = {\n  main = {\n  }\n}\n"
    );
}

/// Verifies: nothing a sound unit's filter refuses is asked (REQ-SEC-255),
/// and no unit is granted a family it does not open. Technique: partition
/// over the hardware -- a sound card alone, and a sound card with
/// Bluetooth, where the image lays PipeWire's Bluetooth plugin -- and over
/// the three units. Oracle: PipeWire 1.4.2's Bluetooth plugin opens a
/// controller's audio channel, `socket(AF_BLUETOOTH, SOCK_SEQPACKET,
/// BTPROTO_SCO)` (`backend-native.c`, `sco_listen`), in the process that
/// makes its enumerator, which WirePlumber 0.5.8's Bluetooth monitor makes
/// in its own (`monitors/bluez.lua`): refused it, the kernel recorded the
/// refusal of `wireplumber@<uid>.service` on the QEMU test's machine with
/// Bluetooth (row c8f34e5115).
#[test]
fn only_wireplumber_opens_bluetooth_s_sockets_and_only_where_the_plugin_is_laid() {
    let person = "users:\n  - name: ada\n    service: false\n";
    for (hardware, laid) in [
        ("hardware: [audio]\n", false),
        ("hardware: [audio, bluetooth]\n", true),
    ] {
        let source = format!("{hardware}{person}");
        let (image, _) = asked_and_written("", &source);
        for (sound, file) in SOUND_PROGRAMS.iter().zip(sound_unit_files(ada(&source))) {
            let unit = text(&image, &file);
            let families: Vec<&str> = unit
                .lines()
                .filter_map(|line| line.strip_prefix("RestrictAddressFamilies="))
                .flat_map(str::split_whitespace)
                .collect();
            assert!(!families.is_empty(), "{file} says its families:\n{unit}");
            let wireplumber = sound.program == "/usr/bin/wireplumber";
            assert_eq!(
                families.contains(&"AF_BLUETOOTH"),
                laid && wireplumber,
                "{hardware:?} {file}: {families:?}"
            );
        }
    }
}

#[test]
fn the_packages_follow_what_the_machine_carries() {
    assert_eq!(packages(false), SOUND);
    assert_eq!(packages(true), [SOUND, FRAMEWORK].concat());
}

#[test]
fn each_sound_program_is_a_unit_of_the_system_s_manager_in_the_person_s_session_slice() {
    // Requirement (D-20261223-0720-3, D-20261223-0822; decision 0220): the
    // sound stack runs as the person, a unit of the system's manager in the
    // person's root-owned session slice, started with the person's first
    // login and ended with the last, a client bound to its server, each
    // started again however its process ended -- a clean exit too, the
    // person's `pkill pipewire`, after which nothing else would start it
    // (review of 01-sessionunits, round 2, finding 1). Technique: one case
    // a program, its unit read back whole for the lines that say so.
    // Oracle: systemd.unit(5) (`BindsTo=`, `Wants=`, `After=`, `.wants/`),
    // systemd.exec(5) (`User=`), systemd.service(5) (`Restart=always`:
    // restarted on a clean exit as on a failure, never after a stop of the
    // unit), systemd.resource-control(5) (`Slice=`, `DeviceAllow=`).
    let image = common::build(DESKTOP, &Recording::default());
    let uid = ada(DESKTOP);
    let runtime = format!("user-runtime-dir@{uid}.service");
    let pipewire = format!("pipewire@{uid}.service");
    for (sound, file) in SOUND_PROGRAMS.iter().zip(sound_unit_files(uid)) {
        let unit = text(&image, &file);
        let name = file.rsplit('/').next().expect("a name");
        for line in [
            "User=ada".to_owned(),
            format!("Slice=user-{uid}-session.slice"),
            format!("ExecStart={}", sound.program),
            "Restart=always".to_owned(),
            // Its own runtime directory, named without the instance's `@`.
            format!(
                "RuntimeDirectory={}",
                name.trim_end_matches(".service").replacen('@', "-", 1)
            ),
            format!(
                "XDG_RUNTIME_DIR=/run/{}/runtime",
                name.trim_end_matches(".service").replacen('@', "-", 1)
            ),
            format!(
                "BindPaths=/run/user/{uid}:/run/{}/runtime",
                name.trim_end_matches(".service").replacen('@', "-", 1)
            ),
            // The person's own manager's sockets in it hidden: a sound
            // service is no client of that manager.
            format!(
                "InaccessiblePaths=-/run/{}/runtime/systemd",
                name.trim_end_matches(".service").replacen('@', "-", 1)
            ),
        ] {
            assert!(
                unit.lines().any(|said| said.ends_with(&line)),
                "{line} in {file}:\n{unit}"
            );
        }
        let bound = unit
            .lines()
            .find_map(|line| line.strip_prefix("BindsTo="))
            .expect("bound");
        match sound.client_of {
            None => assert_eq!(bound, runtime, "{file}"),
            Some(_) => assert_eq!(bound, format!("{runtime} {pipewire}"), "{file}"),
        }
        // After the person's own manager, whose socket the person's bus
        // is; and one that sees a place of the home after the person's
        // unit that makes it (D-20261226-1659), which it wants.
        let manager = format!("user@{uid}.service");
        let places = atomos_config::schema::desktop::places_unit("ada");
        let mut wanted = vec![manager.as_str()];
        if !sound.places.is_empty() {
            wanted.push(places.as_str());
        }
        let listed = |directive: &str| -> Vec<&str> {
            unit.lines()
                .filter_map(|line| line.strip_prefix(directive))
                .flat_map(|units| units.split(' '))
                .collect()
        };
        assert_eq!(listed("Wants="), wanted, "{file}");
        let after = listed("After=");
        assert!(
            wanted.iter().all(|unit| after.contains(unit)),
            "{file}:\n{unit}"
        );
        // The server with the person's login, a client with its server.
        let started_with = match sound.client_of {
            None => runtime.clone(),
            Some(_) => pipewire.clone(),
        };
        assert!(
            image.exists(&format!("/etc/systemd/system/{started_with}.wants/{name}")),
            "{name} started with {started_with}"
        );
    }
    // The server and its session manager open the sound cards and the
    // cameras; the PulseAudio server neither.
    let devices = |file: &str| -> Vec<String> {
        text(&image, file)
            .lines()
            .filter_map(|line| line.strip_prefix("DeviceAllow="))
            .map(str::to_owned)
            .collect()
    };
    let files = sound_unit_files(uid);
    let rows = ["char-alsa rw", "char-video4linux rw", "char-media rw"];
    assert_eq!(devices(&files[0]), rows);
    assert_eq!(devices(&files[1]), rows);
    assert_eq!(devices(&files[2]), Vec::<String>::new());
    // WirePlumber hears udev in the machine's namespace and keeps its state
    // in the person's home; the others reach local sockets alone.
    let wireplumber = text(&image, &files[1]);
    assert!(
        wireplumber.contains("RestrictAddressFamilies=AF_NETLINK AF_UNIX\n")
            && !wireplumber.contains("PrivateNetwork=yes")
            && wireplumber.contains(&format!(
                "BindPaths=-/home/ada/.local/state/wireplumber:/run/wireplumber-{uid}/state/wireplumber\n"
            )),
        "{wireplumber}"
    );
    for file in [&files[0], &files[2]] {
        let unit = text(&image, file);
        assert!(
            unit.contains("RestrictAddressFamilies=AF_UNIX\n")
                && unit.contains("PrivateNetwork=yes\n"),
            "{unit}"
        );
    }
}

/// Requirement (archreview-r129 R129-2; decision 0220): each unit of the
/// sound stack keeps the walls the same program had as a unit of the
/// person's own manager beside the baseline -- System V's IPC of its own,
/// and the calls that need a capability refused -- but its user namespace,
/// which beside the baseline's `ProtectProc=invisible` hid every client
/// from PipeWire, so that it held each, WirePlumber too, as a sandboxed app
/// and no client was answered (docs/modules/media.md); and its realtime
/// limit at 0 in place of `RestrictRealtime=yes` (decision 0253, amended
/// 2026-12-30). Technique: every unit of the stack, read back whole.
/// Oracle: systemd.exec(5) (`PrivateIPC=`, `SystemCallFilter=~`,
/// `ProtectProc=`, `PrivateUsers=`, `LimitRTPRIO=`, `RestrictRealtime=`).
#[test]
fn each_sound_unit_keeps_the_walls_it_had_as_a_unit_of_the_person_s_manager_but_its_users() {
    let image = common::build(DESKTOP, &Recording::default());
    for file in sound_unit_files(ada(DESKTOP)) {
        let unit = text(&image, &file);
        for line in [
            "PrivateIPC=yes",
            "SystemCallFilter=~@privileged",
            "ProtectProc=invisible",
        ] {
            assert!(
                unit.lines().any(|said| said == line),
                "{line} in {file}:\n{unit}"
            );
        }
        assert!(
            !unit.lines().any(|said| said.starts_with("PrivateUsers=")),
            "a user namespace of its own in {file}:\n{unit}"
        );
        // Realtime refused by its limit at 0, in the filter's place, as
        // under the person's manager (decision 0253, amended 2026-12-30):
        // the one, never the other beside it.
        assert!(
            unit.lines().any(|said| said == "LimitRTPRIO=0")
                && !unit
                    .lines()
                    .any(|said| said.starts_with("RestrictRealtime=")),
            "the realtime limit in {file}:\n{unit}"
        );
    }
}

/// Requirement (rulebook R22.64, REQ-BOOT-231): each unit of the sound
/// stack, run as the person, opens as many files as every program of the
/// session that must go on -- the server passes a buffer to every client
/// -- above what the apps can leave in flight on the person's count, as it
/// did as a unit of the person's own manager. Technique: every unit of
/// the stack, read back whole. Oracle: systemd.exec(5) (`LimitNOFILE=`).
#[test]
fn each_sound_unit_opens_as_many_files_as_the_session_s_own_programs() {
    let image = common::build(DESKTOP, &Recording::default());
    let limit = format!(
        "LimitNOFILE={}",
        atomos_modules::systemd::person::SESSION_FILES
    );
    for file in sound_unit_files(ada(DESKTOP)) {
        let unit = text(&image, &file);
        assert!(
            unit.lines().any(|said| said == limit),
            "{limit} in {file}:\n{unit}"
        );
    }
}

#[test]
fn the_place_of_wireplumber_s_state_is_made_the_person_s_before_her_login() {
    // Requirement: a place a unit binds is made, the person's, before the
    // unit starts (the coordinator's ruling (b) of 2026-12-23). Technique:
    // the rules the storage module writes for a person with sound and no
    // desktop. Oracle: tmpfiles.d(5): `d` makes a directory, and every
    // directory between the home and the place is named, since tmpfiles
    // would make a missing parent as root's.
    let source = "hardware: [audio]\nusers:\n  - name: ada\n    service: false\n";
    let (image, _) = asked_and_written("", source);
    let rules = text(&image, atomos_modules::storage::SESSION_PLACES);
    let made: Vec<&str> = rules
        .lines()
        .filter(|line| line.starts_with("d "))
        .collect();
    assert_eq!(
        made,
        [
            "d /home/ada/.local :0700 - - -",
            "d /home/ada/.local/state :0700 - - -",
            "d /home/ada/.local/state/wireplumber :0700 - - -",
        ]
    );
    // Made by her own unit, as the desktop's persons' places are
    // (D-20261226-1659), though she has no desktop.
    let places = atomos_config::schema::desktop::places_unit("ada");
    assert!(
        image.exists(&format!("/etc/systemd/system/{places}")),
        "{places} is not written"
    );
}

#[test]
fn a_person_of_the_sound_stack_the_planner_does_not_write_is_refused() {
    // Requirement: the build runs only what the planner wrote, and refuses
    // a step it did not write rather than guess at it. Technique: the
    // planned step with each line of its persons broken in one way. Oracle:
    // the planner's own line, `person:uid` with a number (the test above).
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;

    let source = "hardware: [audio]\nusers:\n  - name: ada\n    service: false\n";
    let [planned] = steps("", source).try_into().expect("one step");
    for persons in ["ada", "ada:", "ada:a thousand", "ada:-1"] {
        let sandbox = Recording::default();
        let mut image = common::image();
        let mut build = Build {
            image: &mut image,
            sources: &atomos_modulekit::sources::Sources::new("/nonexistent"),
            sandbox: &sandbox,
            written: &atomos_modulekit::written::Written::default(),
        };
        let step = planned.clone().with("persons", persons);
        let Err(error) = atomos_modules::media::Media.run(&step, &mut build) else {
            panic!("{persons:?} should be refused");
        };
        assert!(
            error.to_string().contains(&format!(
                "a person of the sound stack's written {persons:?}, which the planner does not \
                 write"
            )),
            "{persons:?}: {}",
            atomos_error::said(&error)
        );
    }
}

/// Verifies: REQ-SEC-255 (nothing a sound unit's filter refuses is asked).
/// Technique: partition over PipeWire's configurations that load
/// `module-rt` (the server's, its PulseAudio server's, its clients'), each
/// with the drop-in and without. Oracle: reference -- PipeWire's own reader.
#[test]
#[ignore = "an oracle: needs pw-config, and the mechanism stage runs it"]
fn pw_config_merges_realtime_asked_into_each_configuration_s_module_rt_args() {
    // The coordinator's ruling of 2026-12-29 on denialsall's review:
    // PipeWire's own reader of its configuration, given the host's file and
    // the module's drop-in beside it, merges `rlimits.enabled` off and
    // `nice.level` at 20 into `module.rt.args` -- the section `module-rt`
    // merges over its arguments -- the very lines the claims look for
    // (and the ruling of 2026-12-30); and without the drop-in, not.
    use atomos_config::media::{REALTIME_ASKED_AS_MERGED, REALTIME_ASKED_BY};

    let (image, _) = asked_and_written("", "hardware: [audio]\n");
    for (name, drop_in) in REALTIME_ASKED_BY {
        let merged = |with_drop_in: bool| {
            let directory = tempfile::Builder::new()
                .prefix("atomos-media-realtime-")
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .expect("a directory of the test's own");
            // The server's own file under each name: the section is laid
            // by the drop-in alone -- Debian's files of PipeWire 1.4.2 name
            // `module.rt.args` in a comment and nowhere else -- and the
            // build machine carries the server's file, not the others'.
            std::fs::copy(
                "/usr/share/pipewire/pipewire.conf",
                directory.path().join(name),
            )
            .expect("PipeWire's own configuration");
            if with_drop_in {
                let drop_ins = directory.path().join(format!("{name}.d"));
                std::fs::create_dir(&drop_ins).expect("made");
                std::fs::write(
                    drop_ins.join("62-atomos-realtime.conf"),
                    text(&image, drop_in),
                )
                .expect("written");
            }
            let out = atomos_testkit::run::command("pw-config")
                .env("PIPEWIRE_CONFIG_DIR", directory.path())
                .args(["--no-colors", "--name", name, "merge", "module.rt.args"])
                .output()
                .expect("pw-config runs");
            assert!(
                out.status.success(),
                "{name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let with = merged(true);
        let without = merged(false);
        for (_, line) in REALTIME_ASKED_AS_MERGED {
            assert!(with.contains(line), "{name}: {line} in:\n{with}");
            assert!(
                !without.contains(line),
                "{name} without the drop-in:\n{without}"
            );
        }
    }
}

/// Verifies: REQ-SOUND-1. Technique: partition. Oracle: reference.
#[test]
#[ignore = "an oracle: needs pw-config, and the mechanism stage runs it"]
fn pw_config_merges_the_graph_s_clock_into_pipewire_s_own_configuration() {
    // Roadmap M22.86, measurement 0447: PipeWire's own reader of its
    // configuration, given the host's `pipewire.conf` and the module's
    // drop-in beside it, merges each setting into `context.properties` as
    // the server does -- the very lines the claims look for; and without
    // the drop-in, none of them, so that a drop-in PipeWire did not read
    // fails.
    use atomos_config::media::clock_as_merged;

    let (image, _) = asked_and_written("", "hardware: [audio]\n");
    let merged = |with_drop_in: bool| {
        let directory = tempfile::Builder::new()
            .prefix("atomos-media-clock-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        std::fs::copy(
            "/usr/share/pipewire/pipewire.conf",
            directory.path().join("pipewire.conf"),
        )
        .expect("PipeWire's own configuration");
        if with_drop_in {
            let drop_ins = directory.path().join("pipewire.conf.d");
            std::fs::create_dir(&drop_ins).expect("made");
            std::fs::write(
                drop_ins.join("61-atomos-clock.conf"),
                text(&image, CLOCK_DROP_IN),
            )
            .expect("written");
        }
        let out = atomos_testkit::run::command("pw-config")
            .env("PIPEWIRE_CONFIG_DIR", directory.path())
            .args([
                "--no-colors",
                "--name",
                "pipewire.conf",
                "merge",
                "context.properties",
            ])
            .output()
            .expect("pw-config runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let with = merged(true);
    let without = merged(false);
    for (setting, line) in clock_as_merged() {
        assert!(with.contains(&line), "{setting}: {line} in:\n{with}");
        assert!(
            !without.contains(&line),
            "{setting} without the drop-in:\n{without}"
        );
    }
}
