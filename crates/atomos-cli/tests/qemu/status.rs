// SPDX-License-Identifier: Apache-2.0

//! The machine's status agent on a booted machine (decision 0302, roadmap
//! M17.45): `atomos-node serve-status` started at boot on the socket
//! systemd holds for it, answering root and a person each in their tier,
//! a check root's alone.
//!
//! Technique: scenario, on the seated desktop's machine -- every machine
//! runs the agent, and this one has a person's account beside root's.
//! Oracles: decision 0302 (every verdict anyone's, a value its tier's),
//! the status model's own reader of a view (`atomos_status::wire::read`,
//! REQ-STATUS-16), and systemd's own Varlink client.

use std::collections::BTreeMap;

use atomos_catalogue::runtime::entries::entry;
use atomos_status::{Status, Tier, wire};
use atomos_testkit::qemu::{plain, workspace};

use crate::acceptance::realtime::a_seated_desktop;
use crate::nothing_failed_to_start;

/// The agent's socket, as the program and its unit name it.
const SOCKET: &str = atomos_node::status::SOCKET;

/// A call of `method` on the agent's socket, by systemd's own Varlink
/// client.
fn call(method: &str) -> String {
    format!("varlinkctl call {SOCKET} de.ts13.atomos.Status.{method} '{{}}'")
}

/// The reply `said`, its view read back as the status it tells.
fn status_answered(said: &str) -> (atomos_json::Value, Status) {
    let reply: atomos_json::Value = atomos_json::from_str(said)
        .unwrap_or_else(|error| panic!("{}: {said}", atomos_error::said(&error)));
    let status = wire::read(reply["status"].clone(), entry)
        .unwrap_or_else(|unread| panic!("{}: {said}", atomos_error::said(&unread)));
    (reply, status)
}

/// Each item's verdict, by its identifier.
fn verdicts(status: &Status) -> BTreeMap<String, String> {
    status
        .items
        .iter()
        .map(|item| {
            (
                item.id().to_string(),
                item.verdict()
                    .map_or("none", |verdict| verdict.word())
                    .to_owned(),
            )
        })
        .collect()
}

#[test]
fn the_status_agent_answers_root_and_a_person_each_in_their_tier() {
    // Booted with every claim held, the agent's socket listens and the
    // agent runs, started at boot. Root's `Get` is told as root's, ada's
    // as anyone's, both read back by the model's reader -- which refuses
    // a view telling a value its tier does not see -- with the same
    // items and the same verdicts. A check is root's: root's is
    // evaluated, ada's answered the last evaluation.
    let at = workspace();
    let seated = a_seated_desktop(&at);
    let socket = seated.as_root(&format!(
        "systemctl show {} -p SubState -p Listen",
        atomos_config::schema::telemetry::STATUS_UNIT.replace(".service", ".socket")
    ));
    println!("READ status: the socket\n{socket}");
    assert!(
        socket.lines().any(|line| line == "SubState=running"),
        "{socket}"
    );
    assert!(
        socket
            .lines()
            .any(|line| line == format!("Listen={SOCKET} (Stream)")),
        "{socket}"
    );
    let root_said = seated.as_root(&call("Get"));
    println!("READ status: root's Get\n{root_said}");
    let ada_said = seated.as_ada(&call("Get"));
    println!("READ status: ada's Get\n{ada_said}");
    let (_, root) = status_answered(&root_said);
    let (_, ada) = status_answered(&ada_said);
    assert_eq!(root.tier, Tier::Root);
    assert_eq!(ada.tier, Tier::Anyone);
    assert!(!root.items.is_empty(), "{root_said}");
    assert_eq!(verdicts(&root), verdicts(&ada));

    let root_checked = seated.as_root(&call("Check"));
    println!("READ status: root's Check\n{root_checked}");
    let ada_checked = seated.as_ada(&call("Check"));
    println!("READ status: ada's Check\n{ada_checked}");
    let (root_reply, _) = status_answered(&root_checked);
    let (ada_reply, _) = status_answered(&ada_checked);
    assert_eq!(
        root_reply["checked"],
        atomos_json::json!(true),
        "{root_checked}"
    );
    assert_eq!(
        ada_reply["checked"],
        atomos_json::json!(false),
        "{ada_checked}"
    );
    nothing_failed_to_start(&plain(&seated.machine.said()), &seated.machine);
}
