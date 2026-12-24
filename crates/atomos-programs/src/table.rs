// SPDX-License-Identifier: Apache-2.0

//! The table, derived from every workspace member's
//! `[package.metadata.atomos]` by `tests/table.rs` and written again by
//! it under `ATOMOS_BLESS=1`: never edited by hand.

use crate::{Datum, Program, Role};

/// `atomos-archive-manager`, built by `crates/atomos-archive-manager`.
pub const ARCHIVE_MANAGER: Program = Program {
    name: "atomos-archive-manager",
    package: "atomos-archive-manager",
    role: Role::App,
    path: "/usr/bin/atomos-archive-manager",
    identifier: Some("de.ts13.atomos.ArchiveManager"),
    data: &[Datum::Entry, Datum::Icons, Datum::Schema, Datum::Catalogue],
    session: false,
    needs: &[&ARCHIVE_READER],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-archive-reader`, built by `crates/atomos-archive-reader`.
pub const ARCHIVE_READER: Program = Program {
    name: "atomos-archive-reader",
    package: "atomos-archive-reader",
    role: Role::Helper,
    path: "/usr/libexec/atomos/atomos-archive-reader",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-calculator`, built by `crates/atomos-calculator`.
pub const CALCULATOR: Program = Program {
    name: "atomos-calculator",
    package: "atomos-calculator",
    role: Role::App,
    path: "/usr/bin/atomos-calculator",
    identifier: Some("de.ts13.atomos.Calculator"),
    data: &[Datum::Entry, Datum::Icons, Datum::Schema, Datum::Catalogue],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-camera`, built by `crates/atomos-camera`.
pub const CAMERA: Program = Program {
    name: "atomos-camera",
    package: "atomos-camera",
    role: Role::App,
    path: "/usr/bin/atomos-camera",
    identifier: Some("de.ts13.atomos.Camera"),
    data: &[Datum::Entry, Datum::Icons, Datum::Schema, Datum::Catalogue],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-clocks`, built by `crates/atomos-clocks`.
pub const CLOCKS: Program = Program {
    name: "atomos-clocks",
    package: "atomos-clocks",
    role: Role::App,
    path: "/usr/bin/atomos-clocks",
    identifier: Some("de.ts13.atomos.Clocks"),
    data: &[Datum::Entry, Datum::Icons, Datum::Schema, Datum::Catalogue],
    session: false,
    needs: &[&CLOCKS_ALARMS, &WAKE],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-clocks-alarms`, built by `crates/atomos-clocks-alarms`.
pub const CLOCKS_ALARMS: Program = Program {
    name: "atomos-clocks-alarms",
    package: "atomos-clocks-alarms",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-clocks-alarms",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-compositor`, built by `crates/atomos-compositor`.
pub const COMPOSITOR: Program = Program {
    name: "atomos-compositor",
    package: "atomos-compositor",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-compositor",
    identifier: None,
    data: &[],
    session: true,
    needs: &[&REALTIME],
    carried: true,
    tested_on_machines: false,
    profile: "release-compositor",
};

/// `atomos-console`, built by `crates/atomos-console`.
pub const CONSOLE: Program = Program {
    name: "atomos-console",
    package: "atomos-console",
    role: Role::App,
    path: "/usr/bin/atomos-console",
    identifier: Some("de.ts13.atomos.Console"),
    data: &[Datum::Entry, Datum::Icons, Datum::Schema, Datum::Catalogue],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-console-host`, built by `crates/atomos-console-host`.
pub const CONSOLE_HOST: Program = Program {
    name: "atomos-console-host",
    package: "atomos-console-host",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-console-host",
    identifier: Some("de.ts13.atomos.ConsoleHost"),
    data: &[Datum::Activation],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-device-signer`, built by `crates/atomos-device-signer`.
pub const DEVICE_SIGNER: Program = Program {
    name: "atomos-device-signer",
    package: "atomos-device-signer",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-device-signer",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: true,
    profile: "release",
};

/// `atomos-document-scanner`, built by `crates/atomos-document-scanner`.
pub const DOCUMENT_SCANNER: Program = Program {
    name: "atomos-document-scanner",
    package: "atomos-document-scanner",
    role: Role::App,
    path: "/usr/bin/atomos-document-scanner",
    identifier: Some("de.ts13.atomos.DocumentScanner"),
    data: &[Datum::Entry, Datum::Icons, Datum::Schema, Datum::Catalogue],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-dyndns`, built by `crates/atomos-dyndns`.
pub const DYNDNS: Program = Program {
    name: "atomos-dyndns",
    package: "atomos-dyndns",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-dyndns",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-feeds`, built by `crates/atomos-feeds`.
pub const FEEDS: Program = Program {
    name: "atomos-feeds",
    package: "atomos-feeds",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-feeds",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-files`, built by `crates/atomos-files`.
pub const FILES: Program = Program {
    name: "atomos-files",
    package: "atomos-files",
    role: Role::App,
    path: "/usr/bin/atomos-files",
    identifier: Some("de.ts13.atomos.Files"),
    data: &[Datum::Entry, Datum::Icons, Datum::Schema, Datum::Catalogue],
    session: false,
    needs: &[&FILES_THUMBNAILER],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-files-thumbnailer`, built by `crates/atomos-files-thumbnailer`.
pub const FILES_THUMBNAILER: Program = Program {
    name: "atomos-files-thumbnailer",
    package: "atomos-files-thumbnailer",
    role: Role::Helper,
    path: "/usr/libexec/atomos/atomos-files-thumbnailer",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-forecasts`, built by `crates/atomos-forecasts`.
pub const FORECASTS: Program = Program {
    name: "atomos-forecasts",
    package: "atomos-forecasts",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-forecasts",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-greeter`, built by `crates/atomos-greeter`.
pub const GREETER: Program = Program {
    name: "atomos-greeter",
    package: "atomos-greeter",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-greeter",
    identifier: None,
    data: &[Datum::Catalogue],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-ingress`, built by `crates/atomos-ingress`.
pub const INGRESS: Program = Program {
    name: "atomos-ingress",
    package: "atomos-ingress",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-ingress",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-init`, built by `crates/atomos-init`.
pub const INIT: Program = Program {
    name: "atomos-init",
    package: "atomos-init",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-init",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-keyring`, built by `crates/atomos-keyring`.
pub const KEYRING: Program = Program {
    name: "atomos-keyring",
    package: "atomos-keyring",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-keyring",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-location`, built by `crates/atomos-location`.
pub const LOCATION: Program = Program {
    name: "atomos-location",
    package: "atomos-location",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-location",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-login`, built by `crates/atomos-login`.
pub const LOGIN: Program = Program {
    name: "atomos-login",
    package: "atomos-login",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-login",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-network-manager`, built by `crates/atomos-network-manager`.
pub const NETWORK_MANAGER: Program = Program {
    name: "atomos-network-manager",
    package: "atomos-network-manager",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-network-manager",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-node`, built by `crates/atomos-node`.
pub const NODE: Program = Program {
    name: "atomos-node",
    package: "atomos-node",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-node",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-notifications`, built by `crates/atomos-notifications`.
pub const NOTIFICATIONS: Program = Program {
    name: "atomos-notifications",
    package: "atomos-notifications",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-notifications",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-picture-loader`, built by `crates/atomos-picture-loader`.
pub const PICTURE_LOADER: Program = Program {
    name: "atomos-picture-loader",
    package: "atomos-picture-loader",
    role: Role::Helper,
    path: "/usr/libexec/atomos/atomos-picture-loader",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-polkit-agent`, built by `crates/atomos-polkit-agent`.
pub const POLKIT_AGENT: Program = Program {
    name: "atomos-polkit-agent",
    package: "atomos-polkit-agent",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-polkit-agent",
    identifier: None,
    data: &[Datum::Catalogue],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-pools`, built by `crates/atomos-pools`.
pub const POOLS: Program = Program {
    name: "atomos-pools",
    package: "atomos-pools",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-pools",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-portal`, built by `crates/atomos-portal`.
pub const PORTAL: Program = Program {
    name: "atomos-portal",
    package: "atomos-portal",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-portal",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-power`, built by `crates/atomos-power`.
pub const POWER: Program = Program {
    name: "atomos-power",
    package: "atomos-power",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-power",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-realtime`, built by `crates/atomos-realtime`.
pub const REALTIME: Program = Program {
    name: "atomos-realtime",
    package: "atomos-realtime",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-realtime",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-reflect`, built by `crates/atomos-reflect`.
pub const REFLECT: Program = Program {
    name: "atomos-reflect",
    package: "atomos-reflect",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-reflect",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-scand`, built by `crates/atomos-scand`.
pub const SCAND: Program = Program {
    name: "atomos-scand",
    package: "atomos-scand",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-scand",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-search-feed`, built by `crates/atomos-search-feed`.
pub const SEARCH_FEED: Program = Program {
    name: "atomos-search-feed",
    package: "atomos-search-feed",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-search-feed",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-secret-service`, built by `crates/atomos-secret-service`.
pub const SECRET_SERVICE: Program = Program {
    name: "atomos-secret-service",
    package: "atomos-secret-service",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-secret-service",
    identifier: None,
    data: &[],
    session: true,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-settingsd`, built by `crates/atomos-settingsd`.
pub const SETTINGSD: Program = Program {
    name: "atomos-settingsd",
    package: "atomos-settingsd",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-settingsd",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-shell`, built by `crates/atomos-shell`.
pub const SHELL: Program = Program {
    name: "atomos-shell",
    package: "atomos-shell",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-shell",
    identifier: Some("de.ts13.atomos.Shell"),
    data: &[Datum::Schema, Datum::Catalogue],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-sound-recorder`, built by `crates/atomos-sound-recorder`.
pub const SOUND_RECORDER: Program = Program {
    name: "atomos-sound-recorder",
    package: "atomos-sound-recorder",
    role: Role::App,
    path: "/usr/bin/atomos-sound-recorder",
    identifier: Some("de.ts13.atomos.SoundRecorder"),
    data: &[Datum::Entry, Datum::Icons, Datum::Schema, Datum::Catalogue],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-system-monitor`, built by `crates/atomos-system-monitor`.
pub const SYSTEM_MONITOR: Program = Program {
    name: "atomos-system-monitor",
    package: "atomos-system-monitor",
    role: Role::App,
    path: "/usr/bin/atomos-system-monitor",
    identifier: Some("de.ts13.atomos.SystemMonitor"),
    data: &[Datum::Entry, Datum::Icons, Datum::Schema, Datum::Catalogue],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-system-settings`, built by `crates/atomos-system-settings`.
pub const SYSTEM_SETTINGS: Program = Program {
    name: "atomos-system-settings",
    package: "atomos-system-settings",
    role: Role::App,
    path: "/usr/bin/atomos-system-settings",
    identifier: Some("de.ts13.atomos.SystemSettings"),
    data: &[Datum::Entry, Datum::Icons, Datum::Schema, Datum::Catalogue],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-testd`, built by `crates/atomos-testd`.
pub const TESTD: Program = Program {
    name: "atomos-testd",
    package: "atomos-testd",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-testd",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-text-editor`, built by `crates/atomos-text-editor`.
pub const TEXT_EDITOR: Program = Program {
    name: "atomos-text-editor",
    package: "atomos-text-editor",
    role: Role::App,
    path: "/usr/bin/atomos-text-editor",
    identifier: Some("de.ts13.atomos.TextEditor"),
    data: &[Datum::Entry, Datum::Icons, Datum::Schema, Datum::Catalogue],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-time`, built by `crates/atomos-time`.
pub const TIME: Program = Program {
    name: "atomos-time",
    package: "atomos-time",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-time",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-update`, built by `crates/atomos-update`.
pub const UPDATE: Program = Program {
    name: "atomos-update",
    package: "atomos-update",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-update",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-wake`, built by `crates/atomos-wake`.
pub const WAKE: Program = Program {
    name: "atomos-wake",
    package: "atomos-wake",
    role: Role::Service,
    path: "/usr/lib/atomos/atomos-wake",
    identifier: None,
    data: &[],
    session: false,
    needs: &[],
    carried: true,
    tested_on_machines: false,
    profile: "release",
};

/// `atomos-weather`, built by `crates/atomos-weather`.
pub const WEATHER: Program = Program {
    name: "atomos-weather",
    package: "atomos-weather",
    role: Role::App,
    path: "/usr/bin/atomos-weather",
    identifier: Some("de.ts13.atomos.Weather"),
    data: &[Datum::Entry, Datum::Icons, Datum::Schema, Datum::Catalogue, Datum::Activation],
    session: false,
    needs: &[],
    carried: false,
    tested_on_machines: false,
    profile: "release",
};

/// Every program of atomos's an image may carry, by name.
pub const PROGRAMS: &[Program] = &[
    ARCHIVE_MANAGER,
    ARCHIVE_READER,
    CALCULATOR,
    CAMERA,
    CLOCKS,
    CLOCKS_ALARMS,
    COMPOSITOR,
    CONSOLE,
    CONSOLE_HOST,
    DEVICE_SIGNER,
    DOCUMENT_SCANNER,
    DYNDNS,
    FEEDS,
    FILES,
    FILES_THUMBNAILER,
    FORECASTS,
    GREETER,
    INGRESS,
    INIT,
    KEYRING,
    LOCATION,
    LOGIN,
    NETWORK_MANAGER,
    NODE,
    NOTIFICATIONS,
    PICTURE_LOADER,
    POLKIT_AGENT,
    POOLS,
    PORTAL,
    POWER,
    REALTIME,
    REFLECT,
    SCAND,
    SEARCH_FEED,
    SECRET_SERVICE,
    SETTINGSD,
    SHELL,
    SOUND_RECORDER,
    SYSTEM_MONITOR,
    SYSTEM_SETTINGS,
    TESTD,
    TEXT_EDITOR,
    TIME,
    UPDATE,
    WAKE,
    WEATHER,
];
