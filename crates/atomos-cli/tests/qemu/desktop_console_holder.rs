// SPDX-License-Identifier: Apache-2.0

//! The console's holder of a desktop session read from the journal of a
//! boot: that it followed the session's stop the attack round asked for,
//! and was never killed -- what the attacked desktop machine's test holds
//! of it.

use std::path::Path;

use crate::acceptance;

/// The attack round of the start of the machine at `port` that asked it
/// (root's key at `root`): the console's holder ended by the session's stop
/// that the round asks for, and was never killed.
pub(super) fn the_holder_followed_the_session_s_asked_stop(port: u16, root: &Path) {
    // The round kills the workload whole and stops it
    // (`layers:lower_layers_serve`, decision 0152), the person's session
    // with it: the session comes back -- every claim of the machine holds
    // again, its desktop's among them. The console's holder stands in the
    // agent's layer and is part of the session's unit, so it follows the
    // stop that is asked for: read from the journal of this boot, the
    // holder's first run ends by that stop and fails not (no `UNIT_RESULT`),
    // the consoles are never put back on the screen, and exactly one new
    // holder starts, before the session's unit starts again and binds to
    // it. A holder killed, or a session that ends unasked, turns this red.
    let holders = its_entries(port, root, HOLDER);
    let started: Vec<&atomos_json::Value> = holders
        .iter()
        .filter(|entry| {
            field(entry, "JOB_TYPE") == Some("start") && field(entry, "JOB_RESULT") == Some("done")
        })
        .collect();
    let [first, new] = started[..] else {
        panic!(
            "{} holders started in the boot, not the boot's and the round's:\n{}",
            started.len(),
            said_of(&holders.iter().collect::<Vec<_>>())
        )
    };
    let held = field(first, "INVOCATION_ID").unwrap_or_else(|| {
        panic!(
            "the holder's first start names no run:\n{}",
            said_of(&[first])
        )
    });
    let ended: Vec<&atomos_json::Value> = holders
        .iter()
        .filter(|entry| field(entry, "INVOCATION_ID") == Some(held))
        .collect();
    assert!(
        ended
            .iter()
            .any(|entry| field(entry, "JOB_TYPE") == Some("stop")
                && field(entry, "JOB_RESULT") == Some("done")),
        "the holder's run {held} did not end by a stop asked for:\n{}",
        said_of(&ended)
    );
    assert!(
        ended
            .iter()
            .all(|entry| field(entry, "UNIT_RESULT").is_none()),
        "the holder's run {held} failed:\n{}",
        said_of(&ended)
    );
    let invocation = |unit: &str| {
        acceptance::pooled::as_root(
            port,
            root,
            &format!("systemctl show -P InvocationID {unit}"),
        )
        .trim()
        .to_owned()
    };
    let now = invocation(HOLDER);
    assert!(
        now != held && field(new, "INVOCATION_ID") == Some(now.as_str()),
        "the holder running ({now}) is not the one started in the round, after {held}:\n{}",
        said_of(&started)
    );
    let stopped = ended
        .iter()
        .copied()
        .filter(|entry| field(entry, "JOB_TYPE") == Some("stop"))
        .filter_map(written_at)
        .min()
        .unwrap_or_else(|| panic!("the holder's stop has no time:\n{}", said_of(&ended)));
    let session = its_entries(port, root, SESSION);
    let session_starts = session
        .iter()
        .filter(|entry| field(entry, "JOB_TYPE") == Some("start"))
        .filter_map(written_at)
        .filter(|at| *at >= stopped)
        .min()
        .unwrap_or_else(|| {
            panic!(
                "{SESSION} did not start again:\n{}",
                said_of(&session.iter().collect::<Vec<_>>())
            )
        });
    assert!(
        written_at(new).is_some_and(|holder_started| holder_started < session_starts),
        "the new holder did not start before {SESSION}:\n{}\n{}",
        said_of(&[new]),
        said_of(&session.iter().collect::<Vec<_>>())
    );
    let consoles = invocation("atomos-consoles.service");
    assert!(
        consoles.is_empty(),
        "atomos-consoles.service ran ({consoles}): the consoles were put back on the screen"
    );
}

/// The unit that holds the console for the desktop's session.
const HOLDER: &str = "atomos-desktop-console.service";

/// The desktop's session, which binds to [`HOLDER`].
const SESSION: &str = "atomos-desktop.service";

/// The service manager's own entries about `unit` of this boot, each a
/// JSON object of the journal's fields, as root reads them.
fn its_entries(port: u16, root: &Path, unit: &str) -> Vec<atomos_json::Value> {
    acceptance::pooled::as_root(
        port,
        root,
        &format!("journalctl --no-pager --quiet -o json --boot _PID=1 UNIT={unit}"),
    )
    .lines()
    .map(|line| {
        atomos_json::from_str(line).unwrap_or_else(|error| {
            panic!(
                "a journal entry that is no JSON ({}): {line}",
                atomos_error::said(&error)
            )
        })
    })
    .collect()
}

/// The field `name` of the journal's `entry`, where it is text.
fn field<'a>(entry: &'a atomos_json::Value, name: &str) -> Option<&'a str> {
    entry.get(name).and_then(atomos_json::Value::as_str)
}

/// When the journal's `entry` was written, in microseconds of the
/// monotonic clock.
fn written_at(entry: &atomos_json::Value) -> Option<u64> {
    field(entry, "__MONOTONIC_TIMESTAMP")?.parse().ok()
}

/// What `entries` say, one line each, with their run and job fields.
fn said_of(entries: &[&atomos_json::Value]) -> String {
    entries
        .iter()
        .map(|entry| {
            format!(
                "{} {} job={}/{} result={} {}",
                field(entry, "__MONOTONIC_TIMESTAMP").unwrap_or("-"),
                field(entry, "INVOCATION_ID").unwrap_or("-"),
                field(entry, "JOB_TYPE").unwrap_or("-"),
                field(entry, "JOB_RESULT").unwrap_or("-"),
                field(entry, "UNIT_RESULT").unwrap_or("-"),
                field(entry, "MESSAGE").unwrap_or("-"),
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}
