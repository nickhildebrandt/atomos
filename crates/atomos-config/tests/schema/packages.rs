// SPDX-License-Identifier: Apache-2.0

//! The packages a file declares, named as Debian names them, and none of a
//! sound server other than PipeWire.

use atomos_config::error::Error;
use atomos_config::media::OTHER_SERVERS;
use indoc::indoc;
use proptest::prelude::*;

use crate::common::projects::alone;
use crate::common::refusals::expect_invalid;

#[test]
fn package_names_that_debian_would_reject_are_rejected() {
    // One rule broken per name: "v" is only too short, "Vim" only uppercase.
    for bad in ["v", "Vim", "vim_extra", "vim/1.2", "-vim", "", "vim>=2"] {
        let invalid = expect_invalid(&format!("packages:\n  - {bad:?}\n"));
        assert_eq!(invalid.field, "packages", "for {bad:?}");
    }
}

#[test]
fn real_package_names_are_accepted() {
    for good in [
        "vim",
        "g++",
        "lib32z1",
        "python3.13",
        "ca-certificates",
        "7zip",
    ] {
        alone(&format!("packages:\n  - {good:?}\n"))
            .unwrap_or_else(|error| panic!("{good} should parse: {}", atomos_error::said(&error)));
    }
}

#[test]
fn a_bad_package_name_names_the_line_it_is_on() {
    let source = indoc! {"
        packages:
          - vim
          - Nope
    "};
    let Error::Invalid(invalid) = alone(source).expect_err("rejected") else {
        panic!("expected a validation error");
    };
    assert_eq!(
        invalid.location.line, 3,
        "the second entry is the bad one: {invalid}"
    );
}

/// Verifies: REQ-IMAGE-380. Technique: partition -- man-db alone, among
/// others, and the names that only begin like it. Oracle: the owner's
/// D-20261227-2253-5, no manual on any image, and the coordinator's ruling
/// (manualsout fix round 1) that `atomos validate` refuses man-db with it.
#[test]
fn man_db_is_refused_at_its_entry_with_its_reason() {
    for (source, line) in [
        ("packages:\n  - man-db\n", 2),
        ("packages:\n  - vim\n  - man-db\n  - curl\n", 3),
    ] {
        let invalid = expect_invalid(source);
        assert_eq!(invalid.field, "packages", "{source:?}");
        assert_eq!(invalid.location.line, line, "{source:?}");
        assert_eq!(
            invalid.problem,
            format!(
                "man-db, the reader of manual pages: {}",
                atomos_config::expectations::NO_MANUAL_TO_READ
            )
        );
        assert!(
            invalid.problem.contains("D-20261227-2253-5"),
            "{}",
            invalid.problem
        );
        assert_eq!(invalid.expected, "a package that is not man-db");
        assert_eq!(
            invalid.remedy,
            "leave out man-db: a program's own --help says how it is used"
        );
    }
    for near in ["man-dbx", "manpages", "groff-base", "mandoc"] {
        alone(&format!("packages:\n  - {near}\n"))
            .unwrap_or_else(|error| panic!("{near}: {}", atomos_error::said(&error)));
    }
}

#[test]
fn udisks_beside_polkit_s_daemon_is_refused_at_the_entry_that_makes_the_pair() {
    // Decision 0203, the coordinator's ruling of 2026-12-24: udisks asks
    // polkit one action for a check, a repair and a label alike, so with
    // polkit's daemon a seated person would repair a medium as root.
    for (source, line) in [
        ("packages:\n  - udisks2\n  - vim\n  - polkitd\n", 4),
        ("packages:\n  - polkitd\n  - udisks2\n", 3),
    ] {
        let invalid = expect_invalid(source);
        assert_eq!(invalid.field, "packages", "{source:?}");
        assert_eq!(invalid.location.line, line, "{source:?}");
        assert_eq!(
            invalid.problem,
            format!(
                "udisks2 beside polkitd: {}",
                atomos_config::expectations::UDISKS_BESIDE_POLKIT
            )
        );
        assert!(
            invalid
                .problem
                .contains("e2fsck and fsck.exfat run in udisksd's own context"),
            "{}",
            invalid.problem
        );
        assert_eq!(invalid.expected, "udisks2 or polkitd, not both");
        assert_eq!(
            invalid.remedy,
            "leave out polkitd, so that udisks answers its root alone, or udisks2"
        );
    }
    // Each alone is a machine like any other.
    for alone_one in ["udisks2", "polkitd"] {
        alone(&format!("packages:\n  - {alone_one}\n"))
            .unwrap_or_else(|error| panic!("{alone_one}: {}", atomos_error::said(&error)));
    }
}

/// The sound servers Debian's trixie ships beside PipeWire, as its index
/// describes them, each with what serves its programs instead -- PipeWire's
/// layer for it, or none, or the configuration's way to it -- and the
/// layer a package may take in its stead: written from the index (R18.7,
/// Q-593), never from the list under test.
const SERVERS: [(&str, &str, &str, Option<&str>); 10] = [
    (
        "bluez-alsa-utils",
        "Bluetooth audio server",
        "atomos 1.0 has no Bluetooth (decision 0406)",
        None,
    ),
    (
        "jackd",
        "JACK's server",
        "pipewire-jack",
        Some("pipewire-jack"),
    ),
    (
        "jackd1",
        "JACK's first server",
        "pipewire-jack",
        Some("pipewire-jack"),
    ),
    (
        "jackd2",
        "JACK's server",
        "pipewire-jack",
        Some("pipewire-jack"),
    ),
    (
        "libspa-0.2-bluetooth",
        "PipeWire's own Bluetooth plugin",
        "atomos 1.0 has no Bluetooth (decision 0406)",
        None,
    ),
    ("nas", "Network Audio System's server", "no layer", None),
    ("osspd", "OSS Proxy Daemon", "no layer", None),
    (
        "pulseaudio",
        "PulseAudio's daemon",
        "pipewire-pulse",
        Some("pipewire-pulse"),
    ),
    (
        "rplay-server",
        "rplay's network audio server",
        "no layer",
        None,
    ),
    ("sndiod", "sndio's server", "no layer", None),
];

/// Verifies: R18.7. Technique: partition. Oracle: specification.
///
/// Every sound server other than PipeWire, written in `packages`, is
/// refused at its own line -- below a package that is none -- with what
/// it is, the one sound stack and what serves its programs instead; and
/// the list refused is these servers, each once, in the order of their
/// names, each with the layer a package may take in its stead.
#[test]
fn every_other_sound_server_is_refused_at_its_line() {
    let listed: Vec<(&str, Option<&str>)> = OTHER_SERVERS
        .iter()
        .map(|server| (server.package, server.layer))
        .collect();
    let written: Vec<(&str, Option<&str>)> = SERVERS
        .iter()
        .map(|(package, _, _, layer)| (*package, *layer))
        .collect();
    assert_eq!(listed, written);
    for (package, is, instead, _) in SERVERS {
        let invalid = expect_invalid(&format!("packages:\n  - vim\n  - {package}\n"));
        assert_eq!(invalid.field, "packages", "{package}");
        assert_eq!(invalid.location.line, 3, "{package}");
        assert!(
            invalid.problem.starts_with("a second sound server: ") && invalid.problem.contains(is),
            "{package}: {}",
            invalid.problem
        );
        assert_eq!(
            invalid.expected,
            "no sound server but PipeWire, the one sound stack an image carries (Q-593, \
             rulebook R18.7)"
        );
        assert_eq!(invalid.found, format!("{package:?}"));
        assert!(
            invalid.remedy.starts_with("take it out: ") && invalid.remedy.contains(instead),
            "{package}: {}",
            invalid.remedy
        );
    }
}

/// Verifies: R18.7. Technique: partition. Oracle: specification.
///
/// PipeWire with each of its own layers -- for PulseAudio's programs,
/// ALSA's and JACK's -- and the clients' library and tools of PulseAudio
/// and JACK, which serve nobody, are accepted; its Bluetooth plugin is
/// refused with the other servers (decision 0406).
#[test]
fn pipewire_s_own_layers_and_the_clients_libraries_are_accepted() {
    let source = indoc! {"
        packages:
          - pipewire
          - wireplumber
          - pipewire-pulse
          - pipewire-alsa
          - pipewire-jack
          - libpulse0
          - pulseaudio-utils
          - libjack-jackd2-0
    "};
    let config =
        alone(source).unwrap_or_else(|error| panic!("accepted: {}", atomos_error::said(&error)));
    assert_eq!(config.packages.len(), 8);
}

/// Verifies: R18.7. Technique: partition. Oracle: approved.
///
/// The refusal of PulseAudio's daemon as the reader reads it, held to its
/// golden copy.
#[test]
fn a_second_sound_server_s_refusal_reads_as_its_golden_copy() {
    let error = alone("packages:\n  - pulseaudio\n").expect_err("refused");
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/packages/second-sound-server.txt"),
        atomos_error::said(&error),
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R18.7. Technique: property. Oracle: specification.
    ///
    /// A package name Debian allows is refused exactly where it is one of
    /// the sound servers trixie ships beside PipeWire: every name, a server
    /// or not, decided the same way.
    #[test]
    fn a_name_is_refused_as_a_sound_server_exactly_where_it_is_listed(
        name in "[a-z0-9][a-z0-9+.-]{1,12}",
        listed in 0..SERVERS.len(),
        pick in proptest::bool::ANY,
    ) {
        let name = if pick { SERVERS[listed].0.to_owned() } else { name };
        let server = SERVERS.iter().any(|(package, _, _, _)| *package == name);
        let read = alone(&format!("packages:\n  - {name:?}\n"));
        let refused = matches!(
            &read,
            Err(Error::Invalid(invalid)) if invalid.problem.starts_with("a second sound server")
        );
        prop_assert_eq!(refused, server, "{}", name);
        prop_assert_eq!(read.is_ok(), !server, "{}", name);
    }
}
