// SPDX-License-Identifier: Apache-2.0

//! What `atomos-document-store` does run as a program (decision 0334):
//! says its version, as every atomos program does (decision 0068); ends
//! saying why where the session is not named, its bus is not there or its
//! name is another's; and, in user and mount namespaces it enters itself,
//! serves its name on a bus of the test's own until the bus closes, which
//! ends it well.
//!
//! Technique: partition by what the environment gives the program.
//! Oracle: its exit status and what it says, as decision 0068 and §5d rule
//! 27 define them; the interface's description for what it serves.

use std::process::{Child, Stdio};

use atomos_dbus::connection::{Connection, Error};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::{BUS, BUS_PATH, INTROSPECTABLE};
use atomos_dbus::value::Value;
use atomos_document_store::request::{DOCUMENTS, PATH, STORE};
use atomos_document_store::service::{INTROSPECTION, NAME, PATIENCE};
use atomos_namespace::ReverseDomainName;
use atomos_testkit::run::{Run, command, ended};
use atomos_testkit::timeout::Timeout;
use atomos_testkit_bus::bus::Bus;

/// The program.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-document-store");

/// The program started on the bus at `address`, its standard error kept.
fn started(address: &str) -> Child {
    command(PROGRAM)
        .env("DBUS_SESSION_BUS_ADDRESS", address)
        .env("XDG_RUNTIME_DIR", env!("CARGO_TARGET_TMPDIR"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("started")
}

/// The program's status and standard error, once it ended.
fn finished(child: Child) -> (Option<i32>, String) {
    assert!(ended(&child, Timeout::Start).expect("waited"), "it ended");
    let out = child.wait_with_output().expect("its end");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A call of `member` of `interface` on the store's object.
fn method_call(interface: ReverseDomainName, member: &str) -> Message {
    Message::method_call(PATH, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_destination(NAME.word()))
        .expect("a call")
}

/// Verifies: REQ-DOC-13. Technique: partition. Oracle: specification.
#[test]
fn the_program_says_its_version() {
    let out = Run::new(PROGRAM)
        .args(["--version"])
        .output()
        .expect("it runs");
    assert_eq!(out.status.code(), Some(0));
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(said.starts_with("atomos-document-store "), "{said}");
}

/// Verifies: REQ-DOC-13. Technique: partition. Oracle: specification.
#[test]
fn a_session_not_named_or_not_there_ends_the_program_saying_why() {
    let out = Run::new(PROGRAM)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env_remove("XDG_RUNTIME_DIR")
        .output()
        .expect("it runs");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("DBUS_SESSION_BUS_ADDRESS and XDG_RUNTIME_DIR must both be set")
    );
    let (status, said) = finished(started("unix:path=/nonexistent/bus"));
    assert_eq!(status, Some(1));
    assert!(
        said.contains("the session's bus could not be reached"),
        "{said}"
    );
}

/// Verifies: REQ-DOC-13. Technique: partition. Oracle: specification.
#[test]
fn a_name_another_holds_ends_the_program_saying_so() {
    let bus = Bus::start("documents");
    let mut holder = bus.connect();
    assert_eq!(
        holder.request_name(NAME, 4, PATIENCE).expect("asked"),
        1,
        "the test holds the store's name"
    );
    let (status, said) = finished(started(bus.address()));
    assert_eq!(status, Some(1));
    assert!(said.contains("is held by another program"), "{said}");
}

/// Verifies: REQ-DOC-13. Technique: scenario. Oracle: observation.
#[test]
fn the_program_serves_its_name_until_the_bus_closes() {
    let mut bus = Bus::start("documents");
    let mut client = bus.connect();
    let taken = MatchRule::new()
        .kind(Kind::Signal)
        .sender(BUS.word())
        .and_then(|rule| rule.path(BUS_PATH))
        .and_then(|rule| rule.interface(BUS.word()))
        .and_then(|rule| rule.member("NameOwnerChanged"))
        .and_then(|rule| rule.argument(0, NAME.word()))
        .expect("a rule");
    client.add_match(&taken, PATIENCE).expect("followed");
    let child = started(bus.address());
    // The name taken: the program serves. The bus's own word to the
    // client before it -- its name acquired -- is passed over.
    let until = std::time::Instant::now() + Timeout::Start.duration();
    loop {
        let left = until.saturating_duration_since(std::time::Instant::now());
        let signal = client
            .receive(left)
            .expect("heard")
            .expect("the name taken in time");
        let body = signal.body().expect("a body");
        if signal.member().map(AsRef::as_ref) == Some("NameOwnerChanged")
            && body.first() == Some(&Value::from(NAME.word()))
        {
            break;
        }
    }
    let introspected = client
        .call(&method_call(INTROSPECTABLE, "Introspect"), PATIENCE)
        .expect("answered");
    assert_eq!(
        introspected.body().expect("a body"),
        [Value::from(INTROSPECTION)]
    );
    // The test's process is no app's: neither a mount point nor a view.
    for refused in [
        method_call(DOCUMENTS, "GetMountPoint"),
        method_call(STORE, "Mount"),
    ] {
        assert!(matches!(
            Connection::call(&mut client, &refused, PATIENCE),
            Err(Error::Refused { ref name, .. })
                if name == "org.freedesktop.portal.Error.NotAllowed"
        ));
    }
    bus.stop();
    let (status, said) = finished(child);
    assert_eq!(status, Some(0), "{said}");
}
