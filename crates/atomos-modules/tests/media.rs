// SPDX-License-Identifier: Apache-2.0

//! The media stack (decision 0220): the one sound stack where a person's
//! programs make sound, GStreamer with a desktop session, the codecs under
//! patent pools with the project's consent alone, and each sound service
//! confined.
//!
//! What is written and asked for, run against an in-memory image with a
//! stand-in for the sandbox. Whether sound plays and records under the
//! confinement systemd applied is the QEMU test's to ask of a booted machine with a sound
//! card; that systemd scores each drop-in under its ceiling is the oracle's
//! (`hardened.rs`).

mod common;

use atomos_engine::plan::{self, Auxiliary};
use atomos_modules::media::{
    BLUETOOTH, CONSENTED, ENVIRONMENT, FRAMEWORK, NEVER_PLAYED_BY, SOUND, SOUND_SERVICES,
    WIREPLUMBER, WITHOUT_PERMISSION_STORE, packages, turned_off, wireplumber,
};

use common::files::text;
use common::sandboxes::Recording;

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
    for name in SOUND.iter().chain(FRAMEWORK).chain(CONSENTED) {
        assert!(!asked.iter().any(|word| word == name), "{name}: {asked:?}");
    }
    assert!(!image.exists(WIREPLUMBER));
    for service in &SOUND_SERVICES {
        assert!(!image.exists(&service.drop_in()), "{}", service.unit);
        assert!(
            service
                .socket_drop_in()
                .is_none_or(|socket| !image.exists(&socket)),
            "{}",
            service.unit
        );
    }
}

#[test]
fn a_sound_card_brings_the_sound_stack_and_no_media_framework() {
    let (image, asked) = asked_and_written("", "hardware: [audio]\n");
    for name in SOUND {
        assert!(asked.iter().any(|word| word == name), "{name}: {asked:?}");
    }
    for name in FRAMEWORK.iter().chain(CONSENTED) {
        assert!(!asked.iter().any(|word| word == name), "{name}: {asked:?}");
    }
    let [step] = steps("", "hardware: [audio]\n")
        .try_into()
        .expect("one step");
    assert_eq!(
        step.summary,
        "Install the sound stack, and confine the sound services"
    );
    assert_eq!(
        step.inputs.get("packages").map(String::as_str),
        Some("pipewire wireplumber pipewire-pulse pipewire-alsa")
    );
    for service in &SOUND_SERVICES {
        assert!(image.exists(&service.drop_in()), "{}", service.unit);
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
fn a_desktop_session_takes_the_codecs_under_patent_pools_with_the_consent_alone() {
    // The project's own consent (Q-521): the test projects consent.
    let (_, asked) = asked_and_written("", DESKTOP);
    for name in SOUND.iter().chain(FRAMEWORK).chain(CONSENTED) {
        assert!(asked.iter().any(|word| word == name), "{name}: {asked:?}");
    }
    let [step] = steps("", DESKTOP).try_into().expect("one step");
    assert_eq!(
        step.summary,
        "Install the sound stack and GStreamer, and confine the sound services"
    );
    assert_eq!(
        step.inputs.get("packages").cloned(),
        Some(packages(true, true).join(" "))
    );

    let (_, asked) = asked_and_written("proprietary: false\n", DESKTOP);
    for name in SOUND.iter().chain(FRAMEWORK) {
        assert!(asked.iter().any(|word| word == name), "{name}: {asked:?}");
    }
    for name in CONSENTED {
        assert!(!asked.iter().any(|word| word == name), "{name}: {asked:?}");
    }
}

#[test]
fn a_desktop_session_never_autoplugs_the_decoders_r22_18_refuses() {
    // With the consent and without it: libvpx's decoders are the good
    // set's, which both carry.
    for blocks in ["", "proprietary: false\n"] {
        let (image, _) = asked_and_written(blocks, DESKTOP);
        let said = text(&image, ENVIRONMENT);
        let line = said
            .lines()
            .find(|line| !line.starts_with('#'))
            .expect("a setting");
        assert_eq!(
            line,
            "GST_PLUGIN_FEATURE_RANK=vp8dec:NONE,vp9dec:NONE,openh264dec:NONE,libde265dec:NONE",
            "{blocks:?}"
        );
        let [step] = steps(blocks, DESKTOP).try_into().expect("one step");
        assert_eq!(
            step.inputs.get("unranked").map(String::as_str),
            Some("vp8dec,vp9dec,openh264dec,libde265dec")
        );
    }
    assert_eq!(NEVER_PLAYED_BY.len(), 4);
    // Without a desktop session no player is there to rank them for.
    let (image, _) = asked_and_written("", "hardware: [audio]\n");
    assert!(!image.exists(ENVIRONMENT));
    let [step] = steps("", "hardware: [audio]\n")
        .try_into()
        .expect("one step");
    assert!(!step.inputs.contains_key("unranked"));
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
        let said = text(&image, WIREPLUMBER);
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

#[test]
fn the_packages_follow_what_the_machine_carries() {
    assert_eq!(packages(false, true), SOUND);
    assert_eq!(packages(true, false), [SOUND, FRAMEWORK].concat());
    assert_eq!(packages(true, true), [SOUND, FRAMEWORK, CONSENTED].concat());
}

#[test]
fn each_sound_service_is_confined_with_what_it_needs() {
    let image = common::build(DESKTOP, &Recording::default());
    let pipewire = text(&image, &SOUND_SERVICES[0].drop_in());
    assert!(
        pipewire.contains("# PipeWire moves every stream of sound and video"),
        "{pipewire}"
    );
    assert!(
        pipewire.contains(
            "RestrictAddressFamilies=\nRestrictAddressFamilies=AF_UNIX\nPrivateNetwork=yes\n"
        ),
        "{pipewire}"
    );
    assert!(!pipewire.contains("StateDirectory="), "{pipewire}");
    let session = text(&image, &SOUND_SERVICES[1].drop_in());
    assert_eq!(
        SOUND_SERVICES[1].drop_in(),
        "/usr/lib/systemd/user/wireplumber.service.d/90-atomos-hardening.conf"
    );
    // PipeWire's sockets are its socket unit's: it writes nothing of the
    // runtime directory. udev's announcements reach the host's network
    // namespace alone; a client of PipeWire's socket, WirePlumber writes
    // nothing there either.
    assert!(!pipewire.contains("ReadWritePaths="), "{pipewire}");
    assert!(
        session.contains("RestrictAddressFamilies=AF_UNIX AF_NETLINK\n")
            && !session.contains("PrivateNetwork=")
            && !session.contains("ReadWritePaths=")
            && session.ends_with("StateDirectory=wireplumber\n"),
        "{session}"
    );
    let pulse = text(&image, &SOUND_SERVICES[2].drop_in());
    for line in [
        "ProtectHome=read-only\n",
        "RestrictRealtime=yes\n",
        "PrivateIPC=yes\n",
        "InaccessiblePaths=-%t/systemd\n",
        "ReadWritePaths=%t/pulse\n",
        "PrivateNetwork=yes\n",
    ] {
        assert!(pulse.contains(line), "{line:?} in:\n{pulse}");
    }
    // PipeWire's locks, beside its sockets, made by its socket unit as it
    // starts.
    let socket = "/usr/lib/systemd/user/pipewire.socket.d/90-atomos-hardening.conf";
    assert_eq!(SOUND_SERVICES[0].socket_drop_in().as_deref(), Some(socket));
    let made = text(&image, socket);
    assert!(
        made.contains("[Socket]\n# pipewire.service locks each of its sockets by a file beside it")
            && made.ends_with(
                "\nExecStartPre=/usr/bin/touch %t/pipewire-0.lock %t/pipewire-0-manager.lock\n"
            ),
        "{made}"
    );
    // The PulseAudio server's socket unit is held to the people too, and
    // locks nothing; WirePlumber has none, started with PipeWire.
    let pulse = "/usr/lib/systemd/user/pipewire-pulse.socket.d/90-atomos-hardening.conf";
    assert_eq!(SOUND_SERVICES[2].socket_drop_in().as_deref(), Some(pulse));
    assert!(!text(&image, pulse).contains("[Socket]"));
    assert_eq!(SOUND_SERVICES[1].socket_drop_in(), None);
}

#[test]
fn no_system_account_starts_a_sound_service_nor_its_socket() {
    // Root's manager at an SSH login, a service account's, and nobody's,
    // which `su nobody` starts: each skips every one of them. Nobody's id,
    // 65534, is above systemd's system range, so it is named on its own.
    let image = common::build(DESKTOP, &Recording::default());
    let held = "\nConditionUser=!@system\nConditionUser=!nobody\n";
    // The socket units held are the ones the claims ask after.
    assert_eq!(
        SOUND_SERVICES
            .iter()
            .filter_map(atomos_modules::systemd::UserDaemon::socket_unit)
            .collect::<Vec<_>>(),
        atomos_config::media::SOUND_SOCKETS
    );
    for service in &SOUND_SERVICES {
        // Under the header that says who wrote it, before anything else.
        let laid = text(&image, &service.drop_in());
        assert!(laid.contains(".\n[Unit]\n# "), "{laid}");
        assert!(laid.contains(held), "{laid}");
        if let Some(socket) = service.socket_drop_in() {
            let laid = text(&image, &socket);
            assert!(laid.contains(".\n[Unit]\n# "), "{laid}");
            assert!(laid.contains(held), "{laid}");
        }
    }
}
