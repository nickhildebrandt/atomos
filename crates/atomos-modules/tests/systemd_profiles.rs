// SPDX-License-Identifier: Apache-2.0

//! The `AppArmor` profile laid beside a system service's unit (roadmap M4.9,
//! Q-576; the block enforcedonly): the unit builder writes, for every
//! service of class S whose profile is enforced, the profile its manifest
//! compiles to under `/etc/apparmor.d`, named as the unit is; it writes
//! none for a system service whose profile is not enforced -- which no
//! loader would load --, nor for a service of a person's session, a browser
//! or the container host, whose confinement is another part's; and it
//! refuses an enforced service whose manifest names a path a profile cannot
//! say, naming it. Over every configuration the repository holds, built: an
//! image lays the profiles of its enforced units and no other, and every
//! unit of `ENFORCED` it lays is one its configuration enforces, its profile
//! loaded by the one loader (D-20261230-1133 as amended).
//! Partitions over the classes; the oracle the manifest's own compiler.
//! `AppArmor`'s own parser takes every profile an image carries in a test
//! guest alone (crates/atomos-cli/tests/qemu/apparmor.rs): no parser runs on
//! a host (the coordinator's ruling of 2026-12-29).

mod common;

use std::collections::BTreeSet;

use atomos_config::expectations;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;
use atomos_modules::systemd::{self, Service};
use atomos_program_manifest::{Enforcement, Exception, Handed, ProgramManifest, Root, Slice, User};

use common::units::plain;

/// The program whose profile is enforced, by a unit `ENFORCED` names: the
/// device vault's record, of which the record of observed reach holds no
/// row, so that its profile is its manifest's alone.
fn enforced() -> ProgramManifest {
    ProgramManifest {
        name: "atomos-device-vault-record".to_owned(),
        apparmor: Enforcement::Enforced,
        ..plain()
    }
}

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
fn an_enforced_system_service_s_profile_is_its_manifest_s_laid_under_its_unit_s_name() {
    let rootfs = after_install(Rootfs::new(), enforced());
    let laid = text(&rootfs, &profile_path("atomos-device-vault-record"));
    let compiled = enforced()
        .profile(&Handed::default(), &[])
        .expect("a sayable profile")
        .text();
    assert!(
        laid.starts_with(
            "# Written by atomos: the AppArmor profile of the atomos-device-vault-record \
             service, compiled from its manifest as its unit is (decision 0323).\n"
        ),
        "{laid}"
    );
    assert!(laid.ends_with(&compiled), "{laid}");
    let entry = rootfs
        .entry(&profile_path("atomos-device-vault-record"))
        .expect("laid");
    assert_eq!(entry.mode, 0o644);
}

/// Verifies: STD-SEC-38, M4.9 (the block enforcedonly). Technique:
/// partition over the classes, and a system service's enforcement.
/// Oracle: specification.
#[test]
fn no_profile_is_laid_for_an_unenforced_service_a_session_s_a_browser_or_the_container_host() {
    for program in [
        plain(),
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
fn a_path_a_profile_cannot_say_refuses_the_enforced_service_naming_it() {
    let program = ProgramManifest {
        readable: vec!["/srv/../etc".to_owned()],
        ..enforced()
    };
    let mut rootfs = Rootfs::new();
    let refused = systemd::install(&mut rootfs, systemd::ID, &Service::declared(program))
        .expect_err("a step out of a directory");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains(
            "the AppArmor profile of atomos-device-vault-record cannot say \"/srv/../etc\""
        ),
        "{said}"
    );
    assert!(!rootfs.exists(&profile_path("atomos-device-vault-record")));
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

/// The units the image `image` lays, by their unit files under systemd's
/// directories of units, that `listed` names.
fn laid_of(image: &Rootfs, listed: impl Fn(&str) -> bool) -> BTreeSet<String> {
    image
        .entries()
        .keys()
        // The image's keys are its paths without their leading `/`.
        .map(|path| path.trim_start_matches('/'))
        .filter(|path| {
            path.starts_with("etc/systemd/system/") || path.starts_with("usr/lib/systemd/system/")
        })
        .filter_map(|path| path.rsplit('/').next())
        .filter(|unit| listed(unit))
        .map(str::to_owned)
        .collect()
}

/// Whether every unit of `ENFORCED` the machine `from` lays (`laid`) is
/// among the units its configuration enforces (`reached`, `enforced_on`'s
/// answer): the error names each missed unit and the machine.
fn reached_where_laid(
    from: &str,
    laid: &BTreeSet<String>,
    reached: &[String],
) -> Result<(), String> {
    let missed: Vec<&str> = laid
        .iter()
        .map(String::as_str)
        .filter(|unit| !reached.iter().any(|enforced| enforced == unit))
        .collect();
    if missed.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{from} lays {} of ENFORCED, which enforced_on does not reach: its profile is \
             loaded by no loader",
            missed.join(", ")
        ))
    }
}

/// Every configuration there is ([`common::projects::every_configuration`]),
/// each machine built in process with what it copies read from beside its
/// file, and the keys a build reads from beside its project.
fn built_everywhere() -> Vec<(String, common::Built)> {
    common::projects::every_configuration()
        .into_iter()
        .map(|(from, config)| {
            let beside = std::path::Path::new(&from)
                .parent()
                .filter(|directory| directory.is_dir())
                .map_or_else(common::nothing_to_read, Sources::new);
            let built = common::built_config(common::as_built(config), &beside);
            (from, built)
        })
        .collect()
}

/// Verifies: M4.9, D-20261230-1133 as amended (archreview-r152 R152-1
/// (b)). Technique: property over every configuration the repository holds
/// -- the pairwise variants, the examples and the CLI's fixtures, each
/// built. Oracle: the image's own laid units against
/// [`expectations::ENFORCED`], never `enforced_on`'s own parts.
///
/// Every unit of `ENFORCED` an image lays is one its configuration
/// enforces (`enforced_on`), and the one loader of that image names its
/// profile; a name of the list that no configuration lays is said.
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn every_enforced_unit_an_image_lays_is_reached_and_its_profile_loaded() {
    let mut laid_anywhere: BTreeSet<String> = BTreeSet::new();
    let built = built_everywhere();
    assert!(built.len() > 1, "more than one configuration built");
    for (from, built) in &built {
        let laid = laid_of(&built.image, expectations::is_enforced);
        let reached = expectations::enforced_on(&built.config);
        assert_eq!(reached_where_laid(from, &laid, &reached), Ok(()));
        if !laid.is_empty() {
            let loader = text(
                &built.image,
                &format!(
                    "/etc/systemd/system/{}",
                    expectations::profiles_loader_unit()
                ),
            );
            for unit in &laid {
                let profile = format!("/etc/apparmor.d/{}", unit.trim_end_matches(".service"));
                assert!(
                    loader.lines().any(|line| line.starts_with("ExecStart=")
                        && line.split_whitespace().any(|word| word == profile)),
                    "{from}: the one loader does not load {profile}:\n{loader}"
                );
            }
        }
        laid_anywhere.extend(laid);
    }
    let unlaid: Vec<&expectations::Enforced> = expectations::ENFORCED
        .iter()
        .filter(|enforced| !laid_anywhere.iter().any(|unit| enforced.names(unit)))
        .collect();
    eprintln!("the names of ENFORCED no configuration here lays: {unlaid:?}");
    assert!(
        laid_anywhere.contains(atomos_config::schema::storage::ARC_UNIT),
        "{laid_anywhere:?}"
    );
}

/// Verifies: the breaker of
/// [`every_enforced_unit_an_image_lays_is_reached_and_its_profile_loaded`].
/// Technique: mutation of the list, in the test alone. Oracle: the test's
/// own message.
///
/// A unit planted in a copy of `ENFORCED` -- one the pooled machine lays,
/// reached by none of `enforced_on`'s parts -- is missed, by its name and
/// the machine's.
#[test]
fn a_planted_unit_laid_and_reached_by_nothing_is_missed_by_name() {
    let built = common::built(
        "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        \
         path: /srv\n",
    );
    // A unit the pooled machine lays, which no part of `enforced_on`
    // reaches: its pool's import.
    let planted = "atomos-pool-import-data.service";
    let image = built.image;
    let laid = laid_of(&image, |unit| {
        expectations::is_enforced(unit) || unit == planted
    });
    assert!(laid.contains(planted), "{laid:?}");
    let reached = expectations::enforced_on(&built.config);
    assert_eq!(
        reached_where_laid("the pooled machine", &laid, &reached),
        Err(format!(
            "the pooled machine lays {planted} of ENFORCED, which enforced_on does not reach: \
             its profile is loaded by no loader"
        ))
    );
    // Without the planted unit, the same machine holds.
    let shipped = laid_of(&image, expectations::is_enforced);
    assert_eq!(
        reached_where_laid("the pooled machine", &shipped, &reached),
        Ok(())
    );
}

/// The profiles the image `image` lays under `/etc/apparmor.d`, by name --
/// the ABI the profiles name, and its directory, are none.
fn profiles_laid(image: &Rootfs) -> BTreeSet<String> {
    image
        .entries()
        .keys()
        .map(|path| path.trim_start_matches('/'))
        .filter_map(|path| path.strip_prefix("etc/apparmor.d/"))
        .filter(|name| !name.contains('/') && *name != "abi")
        .map(str::to_owned)
        .collect()
}

/// The profiles the units of `image` name by `AppArmorProfile=` -- without
/// `-`, as an enforced unit's alone does --, each unit file's own (a mask,
/// a link, names none): the units whose manifest's `Enforcement` is
/// `Enforced`, as the unit builder writes them.
fn profiles_named(image: &Rootfs) -> BTreeSet<String> {
    image
        .entries()
        .iter()
        .filter(|(_, entry)| matches!(entry.content, atomos_modulekit::rootfs::Content::File(_)))
        .map(|(path, _)| path.trim_start_matches('/'))
        .filter(|path| path.starts_with("etc/systemd/system/") && path.ends_with(".service"))
        .filter(|path| path.matches('/').count() == 3)
        .filter_map(|path| {
            let unit = text(image, &format!("/{path}"));
            unit.lines()
                .find_map(|line| line.strip_prefix("AppArmorProfile="))
                .map(str::to_owned)
        })
        .collect()
}

/// Whether the profiles `laid` are exactly those of the units `enforced`
/// (`enforced_on`'s answer): the error names each profile laid for a unit
/// not enforced, and each enforced unit without its profile.
fn laid_where_enforced(laid: &BTreeSet<String>, enforced: &[String]) -> Result<(), String> {
    let wanted: BTreeSet<String> = enforced
        .iter()
        .map(|unit| unit.trim_end_matches(".service").to_owned())
        .collect();
    let beyond: Vec<&String> = laid.difference(&wanted).collect();
    let missing: Vec<&String> = wanted.difference(laid).collect();
    if beyond.is_empty() && missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "profiles laid for no enforced unit: {beyond:?}; enforced units without their \
             profile: {missing:?}"
        ))
    }
}

/// Verifies: STD-SEC-77, M4.9 (simpler-r31-3 (a); the block
/// enforcedonly). Technique: property over every configuration the
/// repository holds -- the pairwise variants, the examples and the CLI's
/// fixtures, each built. Oracle: the manifests' `Enforcement`, as each
/// enforced unit names its profile (`AppArmorProfile=` without `-`), and
/// the claims' own list (`enforced_on`).
///
/// An image lays the profile of every unit it enforces and of no other: a
/// profile no loader loads confines nothing, and is laid nowhere.
#[test]
fn an_image_lays_the_profiles_of_its_enforced_units_and_no_other() {
    let mut laid_anywhere = 0;
    for (from, built) in &built_everywhere() {
        let laid = profiles_laid(&built.image);
        assert_eq!(laid, profiles_named(&built.image), "{from}");
        let enforced = expectations::enforced_on(&built.config);
        assert_eq!(laid_where_enforced(&laid, &enforced), Ok(()), "{from}");
        laid_anywhere += laid.len();
    }
    assert!(laid_anywhere > 0, "no configuration lays a profile");
}

/// Verifies: the breaker of
/// [`an_image_lays_the_profiles_of_its_enforced_units_and_no_other`].
/// Technique: mutation of what an image lays, in the test alone. Oracle:
/// the test's own message.
///
/// A profile laid for a unit the machine does not enforce -- its pool's
/// import -- is named; and an enforced unit's profile taken away is named.
#[test]
fn a_profile_laid_for_an_unenforced_unit_is_named() {
    let built = common::built(
        "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        \
         path: /srv\n",
    );
    let enforced = expectations::enforced_on(&built.config);
    let laid = profiles_laid(&built.image);
    assert_eq!(laid_where_enforced(&laid, &enforced), Ok(()));
    let mut planted = laid.clone();
    planted.insert("atomos-pool-import-data".to_owned());
    assert_eq!(
        laid_where_enforced(&planted, &enforced),
        Err(
            "profiles laid for no enforced unit: [\"atomos-pool-import-data\"]; enforced units \
             without their profile: []"
                .to_owned()
        )
    );
    let mut taken = laid;
    taken.remove("atomos-scrub-data");
    assert_eq!(
        laid_where_enforced(&taken, &enforced),
        Err(
            "profiles laid for no enforced unit: []; enforced units without their profile: \
             [\"atomos-scrub-data\"]"
                .to_owned()
        )
    );
}
