// SPDX-License-Identifier: Apache-2.0

//! The broker held to the client libraries the rest of the machine speaks
//! with: systemd's sd-bus (`busctl`), GLib's GDBus (`gdbus`) and libdbus
//! (`dbus-send`), each asking the bus itself through a relay that keeps
//! every byte -- and each conversation, replayed into a broker of no
//! socket, written back byte for byte. With `ATOMOS_BLESS=1` each is kept
//! as a transcript under `tests/golden/transcripts/`, which
//! `tests/transcripts.rs` replays without the programs; without it, each
//! must be kept there already. A recording is not held to the transcript
//! kept byte for byte: one of a live conversation differs from run to run
//! in the user and the process it was recorded as and in, and
//! `tests/transcripts.rs` holds what is kept. It is held to it as the same
//! conversation, recorded as any user in any process -- what it shows,
//! every byte the client sent and the bus wrote back, and the kept one
//! written as a transcript is and replayed byte for byte -- so that a
//! blessing leaves a transcript of the same conversation as it is, and
//! writes one that differs (REQ-CI-796).
//!
//! Oracles (§5d rule 33): each asks Debian's program, as an image installs
//! it, pinned and laid over the machine's own in a namespace of its own
//! (decision 0077), and the mechanism stage lays them out and runs them
//! (their oracle group, in `ci/oracles.tsv`).

mod common;

use std::path::Path;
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

/// `program`, Debian's pinned ([`atomos_testkit_oracles::oracle::words`]), run
/// with `arguments` against a fresh bus through a relay -- as its session's
/// bus where `session` says so -- its conversation replayed and held to the
/// transcript `name` as the same conversation ([`same_conversation`]) --
/// blessed, kept as it where it is another: what it said.
fn conversed(name: &str, shows: &str, program: &str, arguments: &[&str], session: bool) -> String {
    let mut bus = started();
    let relay = Relay::start(bus.path().to_owned());
    let arguments: Vec<String> = arguments
        .iter()
        .map(|argument| argument.replace("ADDRESS", &relay.address))
        .collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let words = atomos_testkit_oracles::oracle::words(program);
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
    let path = golden(name);
    let written = transcript.write();
    atomos_testkit::golden::held_by(&path, &written, |kept| {
        Some(same_conversation(&path, kept, &transcript, &written))
    });
    bus.stop();
    output
}

/// The bytes `client` sent as the user `uid`, the user's number put out of
/// sight where the client names it: in `AUTH EXTERNAL`, as the hexadecimal
/// of its decimal digits (the D-Bus specification's EXTERNAL mechanism),
/// which libdbus sends and sd-bus and GDBus leave empty.
fn of_any_user(client: &[u8], uid: u32) -> Vec<u8> {
    let named = format!(
        "AUTH EXTERNAL {}",
        atomos_hexadecimal::encode(uid.to_string())
    );
    let named = named.as_bytes();
    client
        .windows(named.len())
        .position(|window| window == named)
        .map_or_else(
            || client.to_vec(),
            |at| {
                [
                    client.get(..at).unwrap_or_default(),
                    b"AUTH EXTERNAL <user>",
                    client.get(at + named.len()..).unwrap_or_default(),
                ]
                .concat()
            },
        )
}

/// How `kept`, the transcript at `path`, holds to `recorded`, this run's
/// recording, written as `written`: alike where it is the same
/// conversation, recorded as another user or in another process -- what it
/// shows, every byte the client sent but the user's number it names
/// ([`of_any_user`]), every byte the bus wrote back -- written as a
/// transcript is written, and, replayed, the bus writes it back byte for
/// byte, as `tests/transcripts.rs` holds it; otherwise -- another
/// conversation, or no transcript -- it differs, as the two texts do, and
/// blessing writes this run's.
fn same_conversation(path: &Path, kept: &[u8], recorded: &Transcript, written: &str) -> Judged {
    let text = String::from_utf8_lossy(kept);
    let differs = || {
        Judged::Differs(atomos_testkit::golden::difference(
            path,
            kept,
            written.as_bytes(),
        ))
    };
    let Ok(read) = Transcript::parsed(&text) else {
        return differs();
    };
    let same = read.shows == recorded.shows
        && of_any_user(&read.client, read.uid) == of_any_user(&recorded.client, recorded.uid)
        && read.bus == recorded.bus
        && read.write() == text
        && read.replayed() == read.bus;
    if same {
        Judged::Alike(format!(
            "the same conversation, recorded as user {} in process {} rather than as {} in {}",
            recorded.uid, recorded.pid, read.uid, read.pid
        ))
    } else {
        differs()
    }
}

/// The breakers of [`same_conversation`]: a transcript recorded as another
/// user or in another process is alike, and one of another byte the client
/// sent -- the user its `AUTH EXTERNAL` names among them, where it is not
/// the user recorded -- or the bus wrote back, that shows another thing,
/// written otherwise or no transcript at all differs.
///
/// Verifies: REQ-CI-796. Technique: partition. Oracle: specification.
#[test]
fn a_transcript_is_held_as_the_same_conversation() {
    let path = golden("dbus-send-get-name-owner");
    let kept = std::fs::read(&path).expect("kept");
    let read = Transcript::read(&String::from_utf8_lossy(&kept));
    let judged = |kept: &[u8], recorded: &Transcript| {
        same_conversation(&path, kept, recorded, &recorded.write())
    };
    let elsewhere = Transcript {
        pid: read.pid + 1,
        ..read.clone()
    };
    let alike = judged(&kept, &elsewhere);
    assert!(matches!(alike, Judged::Alike(_)), "{alike:?}");
    // Another user, as libdbus names it: its number's digits in hexadecimal.
    let named = |uid: u32| {
        format!(
            "AUTH EXTERNAL {}",
            atomos_hexadecimal::encode(uid.to_string())
        )
    };
    let ours = named(read.uid);
    let client = String::from_utf8_lossy(&read.client).into_owned();
    assert!(client.contains(&ours), "{client:?}");
    let as_another = Transcript {
        uid: read.uid + 68,
        client: client.replace(&ours, &named(read.uid + 68)).into_bytes(),
        ..read.clone()
    };
    let alike = judged(&kept, &as_another);
    assert!(matches!(alike, Judged::Alike(_)), "{alike:?}");
    assert_ne!(as_another.client, read.client);
    let mut sent = read.clone();
    sent.client.push(0);
    let mut answered = read.clone();
    answered.bus.push(0);
    let shows = Transcript {
        shows: "another".to_owned(),
        ..read.clone()
    };
    let misnamed = Transcript {
        client: client.replace(&ours, &named(read.uid + 68)).into_bytes(),
        ..read.clone()
    };
    for other in [sent, answered, shows, misnamed] {
        assert!(
            matches!(judged(&kept, &other), Judged::Differs(_)),
            "{:?} {}",
            other.shows,
            other.uid
        );
    }
    // Written otherwise -- its bytes on one line -- and no transcript.
    let answers: String = read
        .write()
        .lines()
        .filter(|line| line.starts_with('<'))
        .flat_map(|line| [line, "\n"])
        .collect();
    let one_line = format!(
        "# {}\nuid {}\npid {}\n> {}\n{answers}",
        read.shows,
        read.uid,
        read.pid,
        atomos_hexadecimal::encode(&read.client)
    );
    assert!(read.client.len() > 32, "its bytes on more than one line");
    assert!(matches!(
        judged(one_line.as_bytes(), &elsewhere),
        Judged::Differs(_)
    ));
    assert!(matches!(
        judged(b"conflict\n", &elsewhere),
        Judged::Differs(_)
    ));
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
