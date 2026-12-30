// SPDX-License-Identifier: Apache-2.0

//! The broker held to the client libraries the rest of the machine speaks
//! with: systemd's sd-bus (`busctl`), GLib's GDBus (`gdbus`) and libdbus
//! (`dbus-send`), each asking the bus itself through a relay that keeps
//! every byte -- and each conversation, replayed into a broker of no
//! socket, written back byte for byte. With `ATOMOS_BLESS=1` each is kept
//! as a transcript under `tests/golden/transcripts/`, which
//! `tests/transcripts.rs` replays without the programs; without it, each
//! must be kept there already. A recording is not held to the transcript
//! kept byte for byte: one of a live conversation differs from run to run,
//! the process it was recorded in first, and `tests/transcripts.rs` holds
//! what is kept. So these transcripts are the exception to blessing twice
//! writing nothing (REQ-CI-796): every blessing writes each anew.
//!
//! Oracles (§5d rule 33): each asks Debian's program, as an image installs
//! it, pinned and laid over the machine's own in a namespace of its own
//! (decision 0077), and the mechanism stage lays them out and runs them
//! (their oracle group, in `ci/oracles.tsv`).

mod common;

use std::process::Output;

use atomos_testkit::golden::Judged;
use atomos_testkit::run::Run;

use common::bus::{GUID, started};
use common::transcript::{Relay, Transcript, golden};

/// What `run` of `program` said with `arguments`, having ended well.
fn said(run: Run, program: &str, arguments: &[&str]) -> String {
    let Output {
        status,
        stdout,
        stderr,
    } = run
        .env("LC_ALL", "C")
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{program}: {}", atomos_error::said(&error)));
    let said = String::from_utf8(stdout).expect("UTF-8");
    assert!(
        status.success(),
        "{program} {arguments:?}: {status}\n{said}{}",
        String::from_utf8_lossy(&stderr)
    );
    said
}

/// `program`, Debian's pinned ([`atomos_testkit::oracle::words`]), run
/// with `arguments` against a fresh bus through a relay -- as its session's
/// bus where `session` says so -- its conversation replayed and held to the
/// transcript `name` as alike whatever it records -- blessed, kept as it:
/// what it said.
fn conversed(name: &str, shows: &str, program: &str, arguments: &[&str], session: bool) -> String {
    let mut bus = started();
    let relay = Relay::start(bus.path().to_owned());
    let arguments: Vec<String> = arguments
        .iter()
        .map(|argument| argument.replace("ADDRESS", &relay.address))
        .collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let words = atomos_testkit::oracle::words(program);
    let mut run = Run::new(&words[0]).args(&words[1..]);
    if session {
        run = run.env("DBUS_SESSION_BUS_ADDRESS", &relay.address);
    }
    let output = said(run, program, &arguments);
    let (client, written) = relay.recorded();
    let transcript = Transcript {
        shows: shows.to_owned(),
        uid: atomos_syscall::process::getuid().as_raw(),
        pid: std::process::id(),
        client,
        bus: written,
    };
    assert_eq!(
        atomos_hexadecimal::encode(transcript.replayed()),
        atomos_hexadecimal::encode(&transcript.bus),
        "{name}: replayed, the bus writes back what it wrote"
    );
    atomos_testkit::golden::held_by(golden(name), transcript.write(), |_| {
        Some(Judged::Alike(
            "a recording of a live conversation, which differs from run to run; the replay of \
             tests/transcripts.rs holds the transcript kept"
                .to_owned(),
        ))
    });
    bus.stop();
    output
}

#[test]
#[ignore = "an oracle: needs the pinned busctl, and unshare, and the mechanism stage runs it"]
fn sd_bus_lists_the_names_and_owns_one() {
    let said = conversed(
        "busctl-list-names",
        "busctl lists the bus's names",
        "busctl",
        &[
            "--address=ADDRESS",
            "call",
            "org.freedesktop.DBus",
            atomos_dbus::specified::BUS_PATH,
            "org.freedesktop.DBus",
            "ListNames",
        ],
        false,
    );
    assert_eq!(said, "as 2 \"org.freedesktop.DBus\" \":1.1\"\n");
    let said = conversed(
        "busctl-request-name",
        "busctl asks for a name and owns it",
        "busctl",
        &[
            "--address=ADDRESS",
            "call",
            "org.freedesktop.DBus",
            atomos_dbus::specified::BUS_PATH,
            "org.freedesktop.DBus",
            "RequestName",
            "su",
            "de.ts13.atomos.Test",
            "0",
        ],
        false,
    );
    assert_eq!(said, "u 1\n");
}

#[test]
#[ignore = "an oracle: needs the pinned gdbus, and unshare, and the mechanism stage runs it"]
fn gdbus_asks_the_bus_its_id() {
    let said = conversed(
        "gdbus-get-id",
        "gdbus asks the bus its GUID",
        "gdbus",
        &[
            "call",
            "--session",
            "--dest",
            "org.freedesktop.DBus",
            "--object-path",
            atomos_dbus::specified::BUS_PATH,
            "--method",
            "org.freedesktop.DBus.GetId",
        ],
        true,
    );
    assert_eq!(said, format!("('{GUID}',)\n"));
}

#[test]
#[ignore = "an oracle: needs the pinned dbus-send, and unshare, and the mechanism stage runs it"]
fn libdbus_asks_who_owns_the_bus_and_introspects_it() {
    let said = conversed(
        "dbus-send-get-name-owner",
        "dbus-send asks who owns the bus's name",
        "dbus-send",
        &[
            "--bus=ADDRESS",
            "--print-reply=literal",
            "--dest=org.freedesktop.DBus",
            atomos_dbus::specified::BUS_PATH,
            "org.freedesktop.DBus.GetNameOwner",
            "string:org.freedesktop.DBus",
        ],
        false,
    );
    assert_eq!(said.trim(), "org.freedesktop.DBus");
    let said = conversed(
        "dbus-send-introspect",
        "dbus-send introspects the bus",
        "dbus-send",
        &[
            "--bus=ADDRESS",
            "--print-reply=literal",
            "--dest=org.freedesktop.DBus",
            atomos_dbus::specified::BUS_PATH,
            "org.freedesktop.DBus.Introspectable.Introspect",
        ],
        false,
    );
    assert!(
        said.contains("<interface name=\"org.freedesktop.DBus.Monitoring\">"),
        "{said}"
    );
}
