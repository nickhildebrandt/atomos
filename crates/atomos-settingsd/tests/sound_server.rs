// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's sound against PipeWire's own daemon (decision 0241,
//! amended 2026-12-29; PipeWire 1.4.2 as `ci/host-setup.sh` installs it): a
//! daemon of the test's own on a runtime directory of its own, its
//! `pipewire-0` there, with three null devices -- two sinks and a source --
//! and no session manager; the defaults held in its metadata, as
//! WirePlumber holds them.
//!
//! Without a session manager PipeWire takes a volume and a muting and
//! applies neither to a node it has not given a route (measured 2026-12-24
//! through its `PulseAudio` server: the converter is set, and a client that
//! reads afresh reads the volume unchanged; measured 2026-12-25: the node's
//! own `pw-cli set-param` of its `Props` leaves `pw-dump` reading 1.0 too,
//! every node suspended and nothing linked), and the build machines carry
//! no WirePlumber, nor are they given one for it (the coordinator,
//! 2026-12-25); a default chosen is the configured one, which WirePlumber
//! makes the default. Here each change is held to what the shell writes
//! and the daemon's answer to it -- no refusal before the sync that follows
//! it --, which does not prove the level taken: the level read back is the
//! QEMU case's, follow-up brief 03-quicksettingsqemu, on a machine where
//! WirePlumber runs as on a real one.
//!
//! The daemon's connection is driven as its loop drives it -- waited on in
//! `poll(2)` until its descriptor is ready or its next attempt is due, then
//! served.

mod common;

use std::path::Path;
use std::process::{Child, Stdio};
use std::time::Instant;

use atomos_journal::message::settingsd::SETTINGSD_SOUND_CHANGE_REFUSED;
use atomos_pipewire::sound::Direction;
use atomos_settingsd::sound::Change;
use atomos_settingsd::sound::connection::Connection;
use atomos_testkit::bus::{CLOSED, SESSION_BUS};
use atomos_testkit::timeout::Timeout;

use common::Journal;
use common::machine::PACE;
use common::served::{served_until, served_until_it};

/// The daemon's configuration: the native protocol and what a node needs,
/// a driver that clocks the graph, the default metadata holding the two
/// devices -- in JSON, as WirePlumber writes them (atomos-pipewire reads no
/// SPA-JSON's looser form) --, and the three devices, each its ports set up for the volume, as
/// `adapter.auto-port-config` sets them. Its clients are unrestricted, as
/// WirePlumber leaves a person's own programs on the session's socket.
const CONFIGURATION: &str = r#"context.properties = { core.daemon = true core.name = pipewire-0 }
context.spa-libs = {
    audio.convert.* = audioconvert/libspa-audioconvert
    support.* = support/libspa-support
}
context.modules = [
    { name = libpipewire-module-protocol-native }
    { name = libpipewire-module-metadata }
    { name = libpipewire-module-spa-node-factory }
    { name = libpipewire-module-client-node }
    { name = libpipewire-module-access
        args = { access.socket = { pipewire-0 = "unrestricted" } } }
    { name = libpipewire-module-adapter }
    { name = libpipewire-module-link-factory }
]
context.objects = [
    { factory = spa-node-factory
        args = { factory.name = support.node.driver node.name = Dummy-Driver priority.driver = 200000 } }
    { factory = metadata
        args = { metadata.name = default
            metadata.values = [
                { key = default.audio.sink type = "Spa:String:JSON"
                    value = { "name": "atomos_test_speakers" } }
                { key = default.audio.source type = "Spa:String:JSON"
                    value = { "name": "atomos_test_microphone" } }
            ] } }
    { factory = adapter
        args = { factory.name = support.null-audio-sink node.name = "atomos_test_speakers"
            node.description = "Test Speakers" media.class = Audio/Sink audio.position = [ FL FR ]
            device.form-factor = internal
            adapter.auto-port-config = { mode = dsp monitor = true position = preserve } } }
    { factory = adapter
        args = { factory.name = support.null-audio-sink node.name = "atomos_test_headphones"
            node.description = "Test Headphones" media.class = Audio/Sink audio.position = [ FL FR ]
            adapter.auto-port-config = { mode = dsp monitor = true position = preserve } } }
    { factory = adapter
        args = { factory.name = support.null-audio-sink node.name = "atomos_test_microphone"
            node.description = "Test Microphone" media.class = Audio/Source/Virtual audio.position = [ MONO ]
            adapter.auto-port-config = { mode = dsp position = preserve } } }
]
"#;

/// The sink's name.
const SPEAKERS: &str = "atomos_test_speakers";

/// A child ended with the test.
struct Ended(Child);

impl Drop for Ended {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The test's PipeWire daemon, its socket in its runtime directory.
struct Daemon {
    directory: atomos_testkit::shallow::Directory,
    _child: Ended,
}

impl Daemon {
    /// The daemon started; its socket accepts once it is ready, which the
    /// connection waits for by its own attempts.
    fn started() -> Self {
        let directory = atomos_testkit::shallow::directory("sound")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let configuration = directory.path().join("pipewire.conf");
        std::fs::write(&configuration, CONFIGURATION).expect("the configuration");
        let log = std::fs::File::create(directory.path().join("daemon.log")).expect("its log");
        let errors = log.try_clone().expect("its log");
        let child = atomos_testkit::run::command("pipewire")
            .arg("-c")
            .arg(&configuration)
            .env("XDG_RUNTIME_DIR", directory.path())
            .env("PIPEWIRE_RUNTIME_DIR", directory.path())
            .env_remove("PIPEWIRE_REMOTE")
            .env_remove("PULSE_SERVER")
            .env(SESSION_BUS, CLOSED)
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(errors)
            .spawn()
            .unwrap_or_else(|error| {
                panic!(
                    "pipewire, which ci/host-setup.sh installs: {}",
                    atomos_error::said(&error)
                )
            });
        Self {
            directory,
            _child: Ended(child),
        }
    }

    /// Its runtime directory, where its socket is.
    fn runtime(&self) -> &Path {
        self.directory.path()
    }

    /// A recording of its microphone by an application that names itself
    /// `application`, until it is dropped: `pw-record`, of pipewire-bin.
    fn recording(&self, application: &str) -> Ended {
        let child = atomos_testkit::run::command("pw-record")
            .args([
                "-R",
                "pipewire-0",
                "--target",
                "atomos_test_microphone",
                "-P",
            ])
            .arg(format!("{{ application.id = \"{application}\" }}"))
            .args(["--raw", "-"])
            .env("PIPEWIRE_RUNTIME_DIR", self.directory.path())
            .env(SESSION_BUS, CLOSED)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|error| panic!("pw-record: {}", atomos_error::said(&error)));
        Ended(child)
    }

    /// What it said.
    fn log(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("daemon.log")).unwrap_or_default()
    }
}

/// A connection to the socket in `runtime` as the daemon opens one: its attempts every
/// twentieth of a second, its requests answered within the bound of an
/// answer.
fn connected(runtime: &Path, journal: &mut Journal) -> Connection {
    Connection::start(
        runtime,
        (PACE.retry_first, PACE.retry_longest),
        Timeout::Answer.duration(),
        Instant::now(),
        journal,
    )
}

#[test]
fn the_server_s_sound_is_read_and_each_change_acknowledged_by_it() {
    // Requirement: M22.12, the volume through PipeWire (decision 0241,
    // amended 2026-12-29); the state read through atomos-pipewire.
    // Technique: state transition against the real daemon. Oracle: the
    // daemon's own nodes and defaults, and its answer to each write the
    // shell's change makes -- not the
    // level taken, which a PipeWire without WirePlumber never applies: that
    // is read back by the QEMU case of follow-up brief 03-quicksettingsqemu
    // (M22.12's trace, roadmap M22.19's Waits).
    let daemon = Daemon::started();
    let mut journal = Journal::default();
    let mut connection = connected(daemon.runtime(), &mut journal);
    let log = || daemon.log();
    let published = served_until(
        &mut connection,
        &mut journal,
        "the sound",
        &log,
        |published| published.output.device == SPEAKERS && published.input.volume.is_some(),
    );
    assert_eq!(
        published.output.devices,
        [
            (SPEAKERS.to_owned(), "Test Speakers".to_owned()),
            (
                "atomos_test_headphones".to_owned(),
                "Test Headphones".to_owned()
            )
        ]
    );
    assert_eq!(
        published.input.devices,
        [(
            "atomos_test_microphone".to_owned(),
            "Test Microphone".to_owned()
        )],
        "the sinks' monitors are ports, no inputs"
    );
    assert!(!published.recording);
    // PipeWire's own key of what a device is built as, `device.form-factor`,
    // which the sink is given, is read from the node's properties, as
    // `atomos-pipewire` reads a device's and a card's (review of
    // soundnames, finding 2). A card's own properties need a machine with
    // a card, which the null sinks here have not.
    let speakers = connection
        .snapshot()
        .and_then(|snapshot| {
            snapshot
                .outputs
                .iter()
                .find(|device| device.name == SPEAKERS)
        })
        .map(|device| device.form_factor.clone());
    assert_eq!(speakers, Some(Some("internal".to_owned())), "{}", log());
    // The slider, the icon and the submenu: every request a change made
    // answered by the server, none refused.
    let changes = [
        Change::Volume(Direction::Output, 30),
        Change::Volume(Direction::Output, 0),
        Change::Muted(Direction::Output, false),
        Change::Volume(Direction::Input, 40),
        Change::Muted(Direction::Input, true),
        Change::Device(Direction::Output, "atomos_test_headphones".to_owned()),
    ];
    for change in changes {
        let asked = connection.ask(&change, Instant::now(), &mut journal);
        assert!(asked.is_ok(), "{change:?}: {asked:?}");
        served_until_it(
            &mut connection,
            &mut journal,
            &format!("{change:?} answered"),
            &log,
            Connection::answered,
        );
        assert_eq!(
            journal.count(&SETTINGSD_SOUND_CHANGE_REFUSED, ""),
            0,
            "{}",
            journal.text()
        );
    }
    // A recording begun: the input shown; ended: hidden again. The
    // breaker of a recording passed over by its name: a program that
    // names itself the Settings, as any may, is shown recording all the
    // same.
    let recording = daemon.recording("de.ts13.atomos.SystemSettings");
    served_until(
        &mut connection,
        &mut journal,
        "the recording",
        &log,
        |published| published.recording,
    );
    drop(recording);
    served_until(
        &mut connection,
        &mut journal,
        "the recording's end",
        &log,
        |published| !published.recording,
    );
}

#[test]
fn a_device_the_server_does_not_have_is_refused_before_it_is_asked() {
    // Requirement: M22.12, the submenu offers only the server's devices.
    // Technique: partition. Oracle: the server's own list.
    let daemon = Daemon::started();
    let mut journal = Journal::default();
    let mut connection = connected(daemon.runtime(), &mut journal);
    served_until(
        &mut connection,
        &mut journal,
        "the sound",
        &|| daemon.log(),
        |published| published.output.volume.is_some(),
    );
    let refused = connection.ask(
        &Change::Device(Direction::Output, "atomos_test_nowhere".to_owned()),
        Instant::now(),
        &mut journal,
    );
    assert!(refused.is_err(), "{refused:?}");
    // The default chosen again asks nothing, as GNOME's
    // `gvc_mixer_control_change_output` asks nothing of the stream that is
    // the default already; another device is asked.
    let again = connection.ask(
        &Change::Device(Direction::Output, SPEAKERS.to_owned()),
        Instant::now(),
        &mut journal,
    );
    assert_eq!(again, Ok(false));
    let chosen = connection.ask(
        &Change::Device(Direction::Output, "atomos_test_headphones".to_owned()),
        Instant::now(),
        &mut journal,
    );
    assert_eq!(chosen, Ok(true));
}
