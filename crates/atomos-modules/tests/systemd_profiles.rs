// SPDX-License-Identifier: Apache-2.0

//! The `AppArmor` profile laid beside a system service's unit (roadmap M4.9,
//! Q-576): the unit builder writes, for every service of class S, the
//! profile its manifest compiles to under `/etc/apparmor.d`, named as the
//! unit is; it writes none for a service of a person's session, a browser or the
//! container host, whose confinement is another part's; and it refuses a
//! service whose manifest names a path a profile cannot say, naming it.
//! Partitions over the classes; the oracle the manifest's own compiler.
//! `AppArmor`'s own parser takes every profile an image carries in a test
//! guest alone (crates/atomos-cli/tests/qemu/apparmor.rs): no parser runs on
//! a host (the coordinator's ruling of 2026-12-29).

mod common;

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Service};
use atomos_program_manifest::{Exception, Handed, ProgramManifest, Root, Slice, User};

use common::units::plain;

/// Where the profile of the service `name` lies.
fn profile_path(name: &str) -> String {
    format!("/etc/apparmor.d/{name}")
}

/// What `install` lays in an image of `rootfs` for `program`'s service.
fn after_install(mut rootfs: Rootfs, program: ProgramManifest) -> Rootfs {
    systemd::install(&mut rootfs, systemd::ID, &Service::declared(program))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    rootfs
}

/// The text at `path` in `rootfs`.
fn text(rootfs: &Rootfs, path: &str) -> String {
    String::from_utf8(rootfs.read(path).expect("laid").to_vec()).expect("text")
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn a_system_service_s_profile_is_its_manifest_s_laid_under_its_unit_s_name_with_its_header() {
    let rootfs = after_install(Rootfs::new(), plain());
    let laid = text(&rootfs, &profile_path("thing"));
    let compiled = plain()
        .profile(&Handed::default(), &[])
        .expect("a sayable profile")
        .text();
    assert!(
        laid.starts_with(
            "# Written by atomos: the AppArmor profile of the thing service, compiled from its \
             manifest as its unit is (decision 0323).\n"
        ),
        "{laid}"
    );
    assert!(laid.ends_with(&compiled), "{laid}");
    let entry = rootfs.entry(&profile_path("thing")).expect("laid");
    assert_eq!(entry.mode, 0o644);
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn no_profile_is_laid_for_a_session_s_service_a_browser_or_the_container_host() {
    for program in [
        ProgramManifest {
            user: User::Fixed("someone".to_owned()),
            slice: Slice::Account(1000),
            ..plain()
        },
        ProgramManifest {
            user: User::Fixed("someone".to_owned()),
            slice: Slice::Account(1000),
            ..plain()
        }
        .excepted(Exception::Browser),
        ProgramManifest {
            user: User::Root(Root::ContainerHost),
            ..plain()
        }
        .excepted(Exception::ContainerHost),
    ] {
        let class = program.class();
        let rootfs = after_install(Rootfs::new(), program);
        assert!(rootfs.exists("/etc/systemd/system/thing.service"));
        assert!(!rootfs.exists(&profile_path("thing")), "{class:?}");
    }
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn a_path_a_profile_cannot_say_refuses_the_service_naming_it() {
    let program = ProgramManifest {
        readable: vec!["/srv/../etc".to_owned()],
        ..plain()
    };
    let mut rootfs = Rootfs::new();
    let refused = systemd::install(&mut rootfs, systemd::ID, &Service::declared(program))
        .expect_err("a step out of a directory");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("the AppArmor profile of thing cannot say \"/srv/../etc\""),
        "{said}"
    );
    assert!(!rootfs.exists(&profile_path("thing")));
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
///
/// Every word of the devices' vocabulary an operator's service may be
/// granted compiles to a profile: each node or class its word admits is
/// one the profile can say -- a word whose class the profile's table did
/// not know would refuse every service given it.
#[test]
fn every_device_word_s_grant_is_one_a_profile_can_say() {
    for word in atomos_config::schema::devices::Device::ALL {
        let program = ProgramManifest {
            devices: vec![word.grant().admits],
            ..plain()
        };
        let profile = program
            .profile(&Handed::default(), &[])
            .unwrap_or_else(|refused| panic!("{word:?}: {}", atomos_error::said(&refused)));
        assert!(
            profile
                .grants
                .iter()
                .any(|grant| grant.because.starts_with("DeviceAllow=")),
            "{word:?}"
        );
    }
}
