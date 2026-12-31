// SPDX-License-Identifier: Apache-2.0

//! The media stack (decision 0220): the one sound stack where a person's
//! programs make sound, GStreamer with a desktop session, the codecs under
//! patent pools with the project's consent alone, and each sound service
//! confined -- and no WirePlumber: the session's policy is atomos's own,
//! one more of the sound stack's units of the system's manager in the
//! person's session slice (D-20261229-1411, D-20261223-0822), for each
//! person of a machine with sound, desktop or not.
//!
//! What is written and asked for, run against an in-memory image with a
//! stand-in for the sandbox. Whether sound plays and records under the
//! confinement systemd applied is the QEMU test's to ask of a booted
//! machine with a sound card; that systemd scores each unit under its
//! ceiling is the oracle's (`hardened.rs`).

mod common;

use atomos_config::media::{
    ALLOWED_RATES, CLOCK_DROP_IN, DEFAULT_QUANTUM, GRAPH_RATE, METADATA_DROP_IN,
};
use atomos_engine::plan::{self, Auxiliary};
use atomos_modules::media::{
    FRAMEWORK, NEVER_PLAYED_BY, POLICY_READS, SOUND, SOUND_PROGRAMS, decoder_ranks, packages,
    sound_units,
};

use common::files::text;
use common::sandboxes::Recording;

/// The units of the sound stack of the person `ada`, as the image holds
/// them: each of the system's manager.
fn sound_unit_files(uid: u32) -> Vec<String> {
    sound_units("ada", uid)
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

/// The media module's steps for the machine, as the plan orders them.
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
        ["pipewire", "pipewire-pulse", "pipewire-alsa"]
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

/// Verifies: D-20261229-1411 (PipeWire stays, controlled by atomos's own
/// policy; WirePlumber, GLib and Lua go). Technique: partition, a sound
/// card alone, with Bluetooth, and a desktop session. Oracle: the decision.
#[test]
fn no_image_carries_wireplumber_nor_a_word_of_its_configuration() {
    for source in [
        "hardware: [audio]\n",
        "hardware: [audio, bluetooth]\n",
        DESKTOP,
    ] {
        let (image, asked) = asked_and_written("", source);
        assert!(
            !asked.iter().any(|word| word.contains("wireplumber")),
            "{source:?}: {asked:?}"
        );
        assert!(!image.exists("/etc/wireplumber"), "{source:?}");
        assert!(
            !image.exists("/usr/lib/systemd/user/wireplumber.service.d"),
            "{source:?}"
        );
        assert!(
            !image.exists("/usr/lib/systemd/user/pipewire.service.wants/wireplumber.service"),
            "{source:?}"
        );
        let [step] = steps("", source).try_into().expect("one step");
        assert!(
            step.inputs
                .values()
                .all(|value| !value.contains("wireplumber")),
            "{source:?}: {:?}",
            step.inputs
        );
    }
}

/// Verifies: REQ-SOUND-1. Technique: partition. Oracle: specification.
#[test]
fn the_graph_s_clock_is_set_wherever_there_is_sound() {
    // No sound, no clock.
    let (image, _) = asked_and_written("", "");
    assert!(!image.exists(CLOCK_DROP_IN));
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
    }
}

/// Verifies: D-20261229-1411 (the session's policy binds the daemon's
/// `default` metadata, which no session manager makes any more).
/// Technique: partition, no sound, a sound card and a desktop session.
/// Oracle: PipeWire's `pipewire.conf`, whose own `context.objects` leaves
/// the object to the session manager; the factory's argument as
/// `module-metadata` reads it.
#[test]
fn the_daemon_makes_the_session_s_default_metadata_wherever_there_is_sound() {
    let (image, _) = asked_and_written("", "");
    assert!(!image.exists(METADATA_DROP_IN));
    for blocks in ["hardware: [audio]\n", DESKTOP] {
        let (image, _) = asked_and_written("", blocks);
        let written = text(&image, METADATA_DROP_IN);
        assert!(
            written.starts_with("# Written by atomos: the session's defaults"),
            "{written}"
        );
        assert!(
            written.ends_with(
                "context.objects = [\n    \
                 # The session's defaults, made by the daemon itself and living with it: the\n    \
                 # session's policy reads the person's choice there and writes the effective \
                 one.\n    \
                 { factory = metadata\n        \
                 args = { metadata.name = default }\n    \
                 }\n]\n"
            ),
            "{written}"
        );
        // Appended to PipeWire's own objects, never replacing them.
        assert!(!written.contains("override."), "{written}");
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

/// Verifies: nothing a sound unit's filter refuses is asked (REQ-SEC-255),
/// and no unit is granted a family it does not open. Technique: partition
/// over the hardware -- a sound card alone, and a sound card with
/// Bluetooth -- and over the three units. Oracle: PipeWire 1.4.2's
/// Bluetooth plugin opens a controller's audio channel,
/// `socket(AF_BLUETOOTH, SOCK_SEQPACKET, BTPROTO_SCO)` (`backend-native.c`,
/// `sco_listen`), in the process that makes its enumerator; with
/// WirePlumber gone Bluetooth's sound devices are hosted by no program yet
/// (M22.20), so no unit opens Bluetooth's sockets on either machine.
#[test]
fn no_sound_unit_opens_bluetooth_s_sockets_while_none_hosts_the_plugin() {
    let person = "users:\n  - name: ada\n    service: false\n";
    for hardware in ["hardware: [audio]\n", "hardware: [audio, bluetooth]\n"] {
        let source = format!("{hardware}{person}");
        let (image, _) = asked_and_written("", &source);
        for file in sound_unit_files(ada(&source)) {
            let unit = text(&image, &file);
            let families: Vec<&str> = unit
                .lines()
                .filter_map(|line| line.strip_prefix("RestrictAddressFamilies="))
                .flat_map(str::split_whitespace)
                .collect();
            assert!(!families.is_empty(), "{file} says its families:\n{unit}");
            assert!(
                !families.contains(&"AF_BLUETOOTH"),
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
        // Its own runtime directory, named without the instance's `@`.
        let own = name.trim_end_matches(".service").replacen('@', "-", 1);
        for line in [
            "User=ada".to_owned(),
            format!("Slice=user-{uid}-session.slice"),
            format!("ExecStart={}", sound.program),
            "Restart=always".to_owned(),
            format!("RuntimeDirectory={own}"),
            format!("XDG_RUNTIME_DIR=/run/{own}/runtime"),
            format!("BindPaths=/run/user/{uid}:/run/{own}/runtime"),
            // The person's own manager's sockets in it hidden: a sound
            // service is no client of that manager.
            format!("InaccessiblePaths=-/run/{own}/runtime/systemd"),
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
        // is; one that sees a place of the home after the person's unit
        // that makes it (D-20261226-1659), which it wants; and the policy,
        // whose profile is enforced, after the one loader of every enforced
        // profile (roadmap M4.9).
        let manager = format!("user@{uid}.service");
        let places = atomos_config::schema::desktop::places_unit("ada");
        let loader = atomos_config::expectations::profiles_loader_unit();
        let mut wanted = vec![manager.as_str()];
        if !sound.places.is_empty() {
            wanted.push(places.as_str());
        }
        if atomos_config::expectations::is_enforced(name) {
            wanted.push(loader.as_str());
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
    // The server opens the sound cards and the cameras, the session's
    // policy the sound cards alone; the PulseAudio server neither.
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
    assert_eq!(devices(&files[1]), ["char-alsa rw"]);
    assert_eq!(devices(&files[2]), Vec::<String>::new());
    // The session's policy hears the kernel's announcements of its cards in
    // the machine's namespace and keeps the person's choices in the
    // person's home; the others reach local sockets alone.
    let policy = text(&image, &files[1]);
    assert!(
        policy.contains("RestrictAddressFamilies=AF_UNIX AF_NETLINK\n")
            && !policy.contains("PrivateNetwork=yes")
            && policy.contains(&format!(
                "BindPaths=-/home/ada/.local/state/atomos-media-policy:/run/atomos-media-policy-{uid}/state/atomos-media-policy\n"
            )),
        "{policy}"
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
/// from PipeWire, so that it held each, the policy too, as a sandboxed app
/// and no client was answered (docs/modules/media.md); and its realtime
/// limit at 0 in place of `RestrictRealtime=yes` (decision 0253, amended
/// 2026-12-30). Technique: every unit of the stack, read back whole.
/// Oracle: systemd.exec(5) (`PrivateIPC=`, `SystemCallFilter=~`,
/// `ProtectProc=`, `PrivateUsers=`, `LimitRTPRIO=`, `RestrictRealtime=`).
#[test]
fn each_sound_unit_keeps_the_walls_it_had_as_a_unit_of_the_person_s_manager_but_its_users() {
    let image = common::build(DESKTOP, &Recording::default());
    for (sound, file) in SOUND_PROGRAMS.iter().zip(sound_unit_files(ada(DESKTOP))) {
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
        // the one, never the other beside it -- for PipeWire's two, which
        // load `module-rt`; the session's policy, which loads none, keeps
        // the baseline's filter.
        let limited = atomos_config::media::REALTIME_LIMITED.contains(&sound.service);
        assert_eq!(
            (
                unit.lines().any(|said| said == "LimitRTPRIO=0"),
                unit.lines()
                    .any(|said| said.starts_with("RestrictRealtime=")),
            ),
            (limited, !limited),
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
fn the_place_of_the_sound_policy_s_state_is_made_the_person_s_before_her_login() {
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
            "d /home/ada/.local/state/atomos-media-policy :0700 - - -",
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

/// What `pw-config --name pipewire.conf merge <section>` says, given the
/// host's `pipewire.conf` and, where `drop_in` names one, the file of the
/// image `image` at that path beside it as PipeWire reads its drop-ins.
fn merged_by_pw_config(
    image: &atomos_modulekit::rootfs::Rootfs,
    drop_in: Option<&str>,
    section: &str,
) -> String {
    let directory = tempfile::Builder::new()
        .prefix("atomos-media-merged-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    std::fs::copy(
        "/usr/share/pipewire/pipewire.conf",
        directory.path().join("pipewire.conf"),
    )
    .expect("PipeWire's own configuration");
    if let Some(path) = drop_in {
        let drop_ins = directory.path().join("pipewire.conf.d");
        std::fs::create_dir(&drop_ins).expect("made");
        let name = path.rsplit('/').next().expect("a file's name");
        std::fs::write(drop_ins.join(name), text(image, path)).expect("written");
    }
    let out = atomos_testkit::run::command("pw-config")
        .env("PIPEWIRE_CONFIG_DIR", directory.path())
        .args(["--no-colors", "--name", "pipewire.conf", "merge", section])
        .output()
        .expect("pw-config runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Verifies: D-20261229-1411 (the daemon's configuration holds what the
/// session's policy needs of it). Technique: partition, with the drop-in
/// and without it. Oracle: reference -- PipeWire's own reader of its
/// configuration, which merges the drop-in into `context.objects` as the
/// server does, and the modules Debian's `pipewire.conf` loads.
#[test]
#[ignore = "an oracle: needs pw-config, and the mechanism stage runs it"]
fn pw_config_merges_the_default_metadata_and_the_policy_s_modules_are_pipewire_s_own() {
    let (image, _) = asked_and_written("", "hardware: [audio]\n");
    // `pw-config` says each section in the SPA-JSON of its file, comments
    // and all, so the object is looked for in the words outside comments.
    let object = "{ factory = metadata args = { metadata.name = default } }";
    let with = merged_by_pw_config(&image, Some(METADATA_DROP_IN), "context.objects");
    assert!(spoken(&with).contains(object), "{object} in:\n{with}");
    let without = merged_by_pw_config(&image, None, "context.objects");
    assert!(
        !spoken(&without).contains("metadata.name = default"),
        "PipeWire's own configuration makes the object already:\n{without}"
    );
    // The daemon's modules the policy asks of it, loaded by PipeWire's own
    // configuration: a device exported, the adapter its nodes are made by,
    // links, the metadata, and the access module that gives its client the
    // daemon's full permissions on the manager's socket.
    let modules = merged_by_pw_config(&image, None, "context.modules");
    for module in [
        "libpipewire-module-client-device",
        "libpipewire-module-adapter",
        "libpipewire-module-link-factory",
        "libpipewire-module-metadata",
        "libpipewire-module-access",
    ] {
        assert!(
            spoken(&modules).contains(&format!("{{ name = {module} ")),
            "{module} in:\n{modules}"
        );
    }
}

/// The words of SPA-JSON `text` outside its comments, one space between
/// each, as PipeWire's parser reads them.
fn spoken(text: &str) -> String {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or_default())
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
}

/// A person, Ada, and the account of a service, on a machine with a sound
/// card and no desktop.
const A_CARD_AND_A_PERSON: &str = "users:\n  - name: ada\n    service: false\n    shell: \
                                   /bin/bash\n  - name: indexer\n    service: true\n\
                                   hardware: [audio]\n";

/// Verifies: REQ-MEDIAPOLICY-20, D-20261229-1411 (the session's policy in
/// WirePlumber's place, a program of atomos's own), D-20261223-0822 (a
/// session's program is a unit of the system's manager in the person's
/// session slice), D-20261230-0038-3 (a new unit brings its own profile,
/// enforced) and D-20261230-1133 (loaded by the one loader). Technique:
/// specification-based, the unit as the build writes it into the image of
/// a machine with a sound card, a person and a service account, and no
/// desktop. Oracle: the decisions' form -- the person's session slice, ready
/// by its word, a client bound to the person's PipeWire, the host's network
/// namespace with local sockets and netlink alone, the sound cards its one
/// device, the cards' configuration read whole, its own profile enforced
/// and loaded by the one loader -- and none for the service account.
#[test]
fn a_person_of_a_machine_with_a_sound_card_and_no_desktop_has_her_sound_policy() {
    let (image, _) = asked_and_written("", A_CARD_AND_A_PERSON);
    let uid = ada(A_CARD_AND_A_PERSON);
    let name = format!("atomos-media-policy@{uid}");
    let path = format!("/etc/systemd/system/{name}.service");
    let written = text(&image, &path);
    for line in [
        format!("BindsTo=user-runtime-dir@{uid}.service pipewire@{uid}.service\n"),
        format!("Slice=user-{uid}-session.slice\n"),
        "Type=notify\n".to_owned(),
        "User=ada\n".to_owned(),
        "RestrictAddressFamilies=AF_UNIX AF_NETLINK\n".to_owned(),
        "DeviceAllow=char-alsa rw\n".to_owned(),
        format!("AppArmorProfile={name}\n"),
    ] {
        assert!(written.contains(&line), "{line:?} in:\n{written}");
    }
    for read in POLICY_READS {
        assert!(
            written
                .lines()
                .any(|line| line.starts_with("ReadOnlyPaths=") && line.contains(read)),
            "{read} in:\n{written}"
        );
    }
    assert!(
        written.lines().any(|line| line.starts_with("ExecStart=")
            && line.contains(atomos_programs::MEDIA_POLICY.path)),
        "{written}"
    );
    // The choices are the person's, in her home: no state directory of the
    // machine's, which a machine without a pool loses at every start.
    assert!(!written.contains("StateDirectory="), "{written}");
    assert!(!written.contains("PrivateNetwork=yes"), "{written}");
    assert!(!written.contains("AF_INET"), "{written}");
    // Its own profile, compiled from the manifest and loaded by the one
    // loader of every enforced profile, before it starts.
    let loader = "atomos-apparmor-profiles.service";
    assert!(
        written
            .lines()
            .any(|line| line.starts_with("After=") && line.contains(loader)),
        "{written}"
    );
    let loading = text(&image, &format!("/etc/systemd/system/{loader}"));
    assert!(
        loading.contains(&format!("/etc/apparmor.d/{name}")),
        "{loading}"
    );
    let profile = text(&image, &format!("/etc/apparmor.d/{name}"));
    for rule in [
        "/usr/share/alsa/** r,",
        "/usr/share/alsa-card-profile/** r,",
    ] {
        assert!(
            profile.lines().any(|line| line.trim() == rule),
            "{rule} in:\n{profile}"
        );
    }
    // Nobody's but the people's: one policy, hers.
    let policies: Vec<&String> = image
        .entries()
        .keys()
        .filter(|path| {
            path.starts_with("etc/systemd/system/atomos-media-policy@")
                && path.ends_with(".service")
        })
        .collect();
    assert_eq!(policies.len(), 1, "{policies:?}");
    // And the program itself, which no desktop brings here: the media
    // module runs it, and the image carries it for that.
    let runs = atomos_modules::registry()
        .expect("it registers")
        .runs(&common::on("", A_CARD_AND_A_PERSON));
    assert!(
        runs.iter()
            .any(|runs| runs.program == &atomos_programs::MEDIA_POLICY),
        "{runs:?}"
    );
}
