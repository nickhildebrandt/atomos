// SPDX-License-Identifier: GPL-3.0-or-later

//! The sound server of the tests' own, in the session's place: the
//! desktop's one fake `PulseAudio` server
//! (`atomos_desktop_testkit::sound::server`), listing the microphones a
//! test plugs in as the session's server lists its sources, and saying
//! each one plugged in or out as an event, as the server does.
//!
//! The tests of a target run in one process, and its windows follow one
//! server, started once: [`plug`] replaces what is plugged in for the next
//! test.

use std::path::PathBuf;
use std::sync::LazyLock;

use atomos_desktop_testkit::sound::server::{Graph, Jack, NORM, Node, Sound};

/// A microphone a test plugs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Plugged {
    /// The name the sound server knows it by.
    pub name: &'static str,
    /// Its description.
    pub description: &'static str,
    /// Its channels.
    pub channels: usize,
    /// Whether it is the default source.
    pub default: bool,
    /// Whether it is a monitor of an output.
    pub monitor: bool,
}

impl Plugged {
    /// A microphone of `channels`, neither the default nor a monitor.
    pub(crate) const fn microphone(
        name: &'static str,
        description: &'static str,
        channels: usize,
    ) -> Self {
        Self {
            name,
            description,
            channels,
            default: false,
            monitor: false,
        }
    }
}

/// The server, and the directory its socket is in, for the process.
static SERVER: LazyLock<(tempfile::TempDir, Sound)> = LazyLock::new(|| {
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let sound = Sound::start(&directory.path().join("native"), Graph::default())
        .unwrap_or_else(|error| panic!("the tests' sound server: {}", atomos_error::said(&error)));
    (directory, sound)
});

/// Where the server listens.
pub(crate) fn socket() -> PathBuf {
    SERVER.0.path().join("native")
}

/// Makes the server refuse its clients, as one that refuses the person's
/// account does, or take them again.
pub(crate) fn refuse(refusing: bool) {
    SERVER.1.change(|graph| graph.denying = refusing);
}

/// How many clients the server has had: each start of the microphones of
/// any test of the process.
pub(crate) fn starts() -> usize {
    SERVER.1.clients()
}

/// Whether every client let the server go, within an answer's bound.
pub(crate) fn let_go() -> bool {
    SERVER
        .1
        .let_go(atomos_testkit::timeout::Timeout::Answer.duration())
}

/// Plugs in `microphones` in place of what was, said to the client.
pub(crate) fn plug(microphones: &[Plugged]) {
    SERVER.1.change(|graph| {
        graph.inputs = microphones.iter().map(node).collect();
        graph.input = microphones
            .iter()
            .find(|plugged| plugged.default)
            .map(|plugged| plugged.name.to_owned());
    });
}

/// Adds a source described with bytes that are no UTF-8 beside what is
/// plugged in, as a program of the session adds a virtual one so, where
/// `present`, or takes it away; said to the client.
pub(crate) fn undescribed(present: bool) {
    SERVER.1.change(|graph| {
        graph.unreadable = if present {
            vec![node(&Plugged::microphone("virtual.odd", "Odd Source", 2))]
        } else {
            Vec::new()
        };
    });
}

/// The source of `plugged`, as the sound server lists one: on no card, its
/// one port.
fn node(plugged: &Plugged) -> Node {
    Node {
        name: plugged.name.to_owned(),
        description: plugged.description.to_owned(),
        volumes: vec![NORM; plugged.channels],
        muted: false,
        port: Some("analog-input".to_owned()),
        ports: vec![Jack::new("analog-input", "Analog Input")],
        card: None,
        form_factor: None,
        monitor_of: plugged.monitor.then_some(0),
    }
}
