// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos-clocks-alarms started on what it keeps with no room left
//! (`atomos_testkit::full_place`, startsonfullplace): each place it keeps
//! laid while there is room, filled to its last block and its last name,
//! and the program started on it and asked one thing it holds -- its rows
//! of the kit's table, `KEPT`, which the kit's own target holds whole.

use std::path::Path;
use std::process::ExitCode;

use atomos_testkit::full_place::{self, Row};
use atomos_testkit::namespaces::Test;

fn main() -> ExitCode {
    full_place::run(ROWS, TESTS)
}

/// Verifies: REQ-FILE-13. Technique: scenario. Oracle: specification --
/// atomos-clocks-alarms started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[Row {
    name: "atomos_clocks_alarms_rings_its_kept_alarms_on_a_full_home",
    laid: alarms_laid,
    served: alarms_served,
}];

/// That the rows here are the table's for atomos-clocks-alarms.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-clocks-alarms, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-clocks-alarms", ROWS);
}

// The Clocks' alarms: the service's start (`Engine::started`, as the
// service's `started` calls it) reads the alarms and timers kept and
// writes them back only where the time passed since changed them, a
// failure of which it says and goes on -- a later act of the clock, never
// a start that finds them as they stand.

/// The boot the alarms were kept on, and started again on.
const BOOT: &str = "f0111111-2222-4333-8444-555555555555";

/// The alarm kept, by its identifier: 32 hexadecimal digits, as the
/// service makes one.
const ALARM: &str = "0123456789abcdef0123456789abcdef";

/// The alarms' file below the place, as the service names it.
fn alarms(place: &Path) -> std::path::PathBuf {
    place.join("alarms")
}

/// The moment the alarms were kept at, which the clocks the start reads
/// stand at too: the boot's first, at 1 January 2027, midnight.
fn moment() -> atomos_clocks_model::moment::Moment {
    atomos_clocks_model::moment::Moment {
        boot: BOOT.to_owned(),
        since_boot: std::time::Duration::ZERO,
        wall: jiff::Timestamp::from_second(1_798_761_600).expect("a moment"),
    }
}

fn alarms_laid(place: &Path) {
    use atomos_clocks_model::alarm::Alarm;
    use atomos_clocks_model::schedule::Schedule;
    let schedule = Schedule::new(vec![Alarm::new(ALARM.to_owned(), 7, 0)], Vec::new());
    let kept = atomos_clocks_alarms::store::schedule_value(&schedule, &moment());
    atomos_clocks_alarms::store::write(&alarms(place), &kept).expect("alarms kept");
}

fn alarms_served(place: &Path) {
    use atomos_clocks_alarms::bell::{Bell, Sink};
    use atomos_clocks_alarms::clocks::Clocks;
    use atomos_clocks_alarms::engine::Engine;
    let now = moment();
    let clocks = Clocks::fixed(
        BOOT,
        now.wall,
        now.since_boot,
        atomos_clocks_model::TimeZone::UTC,
    )
    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    let engine = Engine::started(
        clocks,
        std::rc::Rc::new(Bell::new(Sink::Silent)),
        None,
        Some(alarms(place)),
        Box::new(Unreached),
    )
    .unwrap_or_else(|why| panic!("its alarms on a full home: {}", atomos_error::said(&why)));
    assert!(
        engine.schedule().alarm(ALARM).is_some(),
        "the alarm kept is not held: {:?}",
        engine.schedule()
    );
}

/// What lies outside the engine, reached by nothing the start does with an
/// alarm that does not ring.
struct Unreached;

impl atomos_clocks_alarms::engine::Outside for Unreached {
    fn notify(&self, id: &str, _: &gio::Notification) {
        panic!("{id} was notified at a start");
    }

    fn rings(&self, id: &str, _: &gio::Notification) {
        panic!("{id} rang at a start");
    }

    fn withdraw(&self, _: &str) {}

    fn changed(&self, _: &glib::Variant, _: &glib::Variant) {}

    fn hold(&self, _: bool) {}
}
