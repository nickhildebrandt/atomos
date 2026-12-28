// SPDX-License-Identifier: Apache-2.0

//! Every app's origin, as its model holds it and its about dialog shows it,
//! is the upstream its manifest declares (the rulebook, R23.12; CONTRIBUTING
//! §5d rule 47): the project's own name, the point followed -- the release
//! by its tag, or the day of the commit followed -- and the licence, read
//! again here by the one reader of the declaration. And every app of the
//! workspace is in the table, found by its role in atomos's table of
//! programs.

use atomos_attribution::{Origin, Point};
use atomos_cargo_workspace::origin::{self, Kind};
use atomos_programs::{PROGRAMS, Role};

/// Every app, by its crate, with its manifest and the origin its model
/// holds.
const APPS: [(&str, &str, Origin); 12] = [
    (
        "atomos-archive-manager",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../atomos-archive-manager/Cargo.toml"
        ),
        atomos_archive_manager_model::origin::ORIGIN,
    ),
    (
        "atomos-calculator",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../atomos-calculator/Cargo.toml"
        ),
        atomos_calculator_model::origin::ORIGIN,
    ),
    (
        "atomos-camera",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-camera/Cargo.toml"),
        atomos_camera_model::origin::ORIGIN,
    ),
    (
        "atomos-clocks",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-clocks/Cargo.toml"),
        atomos_clocks_model::origin::ORIGIN,
    ),
    (
        "atomos-console",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-console/Cargo.toml"),
        atomos_console_model::origin::ORIGIN,
    ),
    (
        "atomos-document-scanner",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../atomos-document-scanner/Cargo.toml"
        ),
        atomos_document_scanner_model::origin::ORIGIN,
    ),
    (
        "atomos-files",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-files/Cargo.toml"),
        atomos_files_model::origin::ORIGIN,
    ),
    (
        "atomos-sound-recorder",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../atomos-sound-recorder/Cargo.toml"
        ),
        atomos_sound_recorder_model::origin::ORIGIN,
    ),
    (
        "atomos-system-monitor",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../atomos-system-monitor/Cargo.toml"
        ),
        atomos_system_monitor_model::origin::ORIGIN,
    ),
    (
        "atomos-system-settings",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../atomos-system-settings/Cargo.toml"
        ),
        atomos_system_settings_model::origin::ORIGIN,
    ),
    (
        "atomos-text-editor",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../atomos-text-editor/Cargo.toml"
        ),
        atomos_text_editor_model::origin::ORIGIN,
    ),
    (
        "atomos-weather",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-weather/Cargo.toml"),
        atomos_weather_model::origin::ORIGIN,
    ),
];

/// The text of the manifest at `path`.
fn manifest_of(path: &str) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("{path} cannot be read: {}", atomos_error::said(&error)))
}

/// Verifies: R23.12 (an app's about text says its upstream as the
/// manifest declares it, never typed a second time). Technique: table,
/// every app. Oracle: specification (the manifest's declaration, read by
/// `atomos_cargo_workspace::origin::read`).
#[test]
fn every_app_s_origin_is_the_upstream_its_manifest_declares() {
    for (app, manifest, origin) in APPS {
        let declared = origin::read(&manifest_of(manifest))
            .unwrap_or_else(|error| panic!("{app}: {}", atomos_error::said(&error)));
        let [upstream] = declared.upstreams() else {
            panic!("{app} declares {} upstreams", declared.upstreams().len());
        };
        let point = match origin.upstream.point {
            Point::Release(release) => (Some(release), None),
            Point::Development(day) => (None, Some(day)),
        };
        let declared_point = match upstream.committed() {
            Some(day) => (None, Some(day)),
            None => (upstream.follows(), None),
        };
        assert_eq!(
            (
                declared.kind(),
                Some(origin.upstream.title),
                point,
                origin.upstream.licence.spdx()
            ),
            (
                Kind::Ported,
                upstream.title(),
                declared_point,
                upstream.licence()
            ),
            "{app}"
        );
    }
}

/// Verifies: R23.12. Technique: inventory, every program whose role is
/// an app. Oracle: specification (atomos's table of programs, which the
/// build derives from each member's `[package.metadata.atomos]`).
#[test]
fn every_app_of_the_workspace_has_its_origin_held() {
    let mut apps: Vec<&str> = PROGRAMS
        .iter()
        .filter(|program| program.role == Role::App)
        .map(|program| program.package)
        .collect();
    apps.sort_unstable();
    apps.dedup();
    assert_eq!(apps, APPS.map(|(app, _, _)| app));
}
