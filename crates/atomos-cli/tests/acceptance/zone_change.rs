// SPDX-License-Identifier: Apache-2.0

//! A change of the machine's zone in a desktop session, followed by the
//! Clocks, their alarm service and Files (decision 0331, roadmap M22.352):
//! each says the new zone in its journal, Files dating a folder it lists
//! from then on in it, and an alarm at seven rings at seven of the new zone.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_testkit::timeout::Timeout;

use super::alarms::CALL;
use super::desktop::{as_ada, as_ada_until};
use super::desktop_apps::activations;
use super::desktop_shell::said_in_the_journal_of;
use super::pooled::as_root;

/// The zone a change of zone moves the machine to: UTC+14 all year, an
/// offset the image's default, UTC, does not share, so that an alarm's
/// instant moves with it.
const ANOTHER_ZONE: &str = "Pacific/Kiritimati";

/// Files's identifier, its unit's (`app-<identifier>.service`), in atomos's
/// namespace as Files names itself (`atomos_files::settings::SCHEMA`).
const FILES: atomos_namespace::ReverseDomainName = atomos_namespace::name!("Files");

/// The seconds of the wall clock seven in the morning is after midnight.
const SEVEN: i64 = 7 * 3_600;

/// When the one alarm `ada`'s alarm service holds rings, as its
/// interface's `Get` says it -- an instant of UTC in RFC 3339's form,
/// `2026-12-24T07:00:00Z` -- and the seconds of UTC's day it rings at.
fn ring_time(port: u16, key: &Path) -> (String, i64) {
    let said = as_ada(port, key, &format!("{CALL} Get"), "the alarms read");
    let rings: Vec<&str> = said
        .split("\"ring-time\" s \"")
        .skip(1)
        .filter_map(|after| after.split('"').next())
        .collect();
    assert_eq!(rings.len(), 1, "one alarm, ringing once: {said}");
    let instant = rings[0];
    let of_day = instant
        .split_once('T')
        .and_then(|(_, time)| time.strip_suffix('Z'))
        .map_or_else(
            || panic!("an instant of UTC: {instant}"),
            |time| {
                time.split(':')
                    .map(|part| {
                        part.parse::<i64>()
                            .unwrap_or_else(|_| panic!("a time: {instant}"))
                    })
                    .fold(0, |seconds, part| seconds * 60 + part)
            },
        );
    (instant.to_owned(), of_day)
}

/// The machine's offset from UTC now, in seconds, as `date +%z` says it.
fn offset(port: u16, key: &Path) -> i64 {
    let said = as_ada(port, key, "date +%z", "the offset read");
    let written = said.trim();
    let number = |digits: &str| -> i64 {
        digits
            .parse()
            .unwrap_or_else(|_| panic!("an offset: {said}"))
    };
    let seconds = number(&written[1..3]) * 3_600 + number(&written[3..5]) * 60;
    if written.starts_with('-') {
        -seconds
    } else {
        seconds
    }
}

/// A change of the machine's zone, as GNOME's Settings make one --
/// timedated's `SetTimezone`, which `timedatectl set-timezone` asks for and
/// which replaces `/etc/localtime` -- followed by the Clocks, their alarm
/// service and Files (decision 0331, roadmap M22.352): with the Clocks and
/// Files open and an alarm at seven ready, each says the new zone in its
/// journal -- Files dating a folder it lists from then on in it --, and the alarm,
/// which rang at seven of the old zone, rings at seven of the new one. Then
/// the zone, the alarm, the Clocks and Files as they were.
pub(crate) fn a_change_of_zone_is_followed(port: u16, key: &Path, root: &Path) {
    let clocks = format!("app-{}.service", atomos_config::schema::desktop::CLOCKS);
    let files = format!("app-{FILES}.service");
    let alarms = atomos_wake_interface::SERVICE;
    let id = "c1c2c3c4c5c6c7c8c9cacbcccdcecfd0";
    let before = as_root(port, root, "timedatectl show -p Timezone --value")
        .trim()
        .to_owned();
    assert_ne!(before, ANOTHER_ZONE, "the machine is in the zone already");
    as_ada(
        port,
        key,
        &format!(
            "{CALL} SetAlarm 'a{{sv}}' 9 id s {id} name s Zone hour x 7 minute x 0 \
             days ax 7 1 2 3 4 5 6 7 state s ready snooze-minutes x 5 ring-minutes x 5 \
             sound s beep-beep && {}",
            activations(&[atomos_config::schema::desktop::CLOCKS.word(), FILES.word()])
        ),
        "the alarm could not be set, or the Clocks and Files not opened",
    );
    for unit in [clocks.as_str(), files.as_str()] {
        as_ada_until(
            port,
            key,
            &format!("systemctl --user is-active {unit} || true"),
            &format!("{unit}'s state"),
            |state| state.trim() == "active",
        );
    }
    let (rang, rang_of_day) = ring_time(port, key);
    assert_eq!(
        (rang_of_day + offset(port, key)).rem_euclid(86_400),
        SEVEN,
        "the alarm rings at {rang}, no seven of {before}"
    );
    as_root(
        port,
        root,
        &format!("timedatectl set-timezone {ANOTHER_ZONE}"),
    );
    let said = format!("the machine's zone is now {ANOTHER_ZONE}");
    // Each said it once the zone changed: its line followed in its unit's
    // journal, from the boot's start.
    for unit in [alarms, clocks.as_str(), files.as_str()] {
        let _at = said_in_the_journal_of(
            port,
            root,
            (&format!("_SYSTEMD_USER_UNIT={unit}"), 0.0),
            &said,
            Timeout::Answer.duration(),
        );
        println!("{unit}: {said}");
    }
    let (rings, rings_of_day) = ring_time(port, key);
    println!("the alarm rang at {rang} in {before}, and rings at {rings} in {ANOTHER_ZONE}");
    assert_ne!(
        rings, rang,
        "the alarm's instant did not move with the zone"
    );
    assert_eq!(
        (rings_of_day + offset(port, key)).rem_euclid(86_400),
        SEVEN,
        "the alarm rings at {rings}, no seven of {ANOTHER_ZONE}"
    );
    as_root(port, root, &format!("timedatectl set-timezone {before}"));
    as_ada(
        port,
        key,
        &format!("{CALL} RemoveAlarm s {id} && systemctl --user stop {clocks} {files}"),
        "the alarm could not be removed, or the Clocks and Files not closed",
    );
}
