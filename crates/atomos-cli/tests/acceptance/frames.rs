// SPDX-License-Identifier: Apache-2.0

//! A desktop session's frames on the machine's screen (roadmap M22.6): the
//! compositor drawing each frame only where it changed, and a frame that
//! changed nothing not at all -- checked against the same frames drawn
//! whole, and measured (measurement 0155).
//!
//! The machine is the desktop machine of [`super::desktop`]. Every app of
//! the kit is opened by its name on the session bus, as a launcher opens it,
//! and draws, and the test types a sentence on the machine's keyboard; the
//! compositor's frame statistics ([`COMPOSITOR_FRAME_STATISTICS`]) and each
//! output's frame record ([`FRAMES_PRESENTED`]), which it says as it stops,
//! are read from the journal by their message, by its program -- the
//! session's PAM login moves the compositor into the person's session
//! scope, so its entries are not the unit's -- and printed on lines that
//! start with [`MEASURED`].
//!
//! **The check.** The compositor asked [`CHECK_EVERY_FRAME`](super::desktop::CHECK_EVERY_FRAME) at its start,
//! by a drop-in of the test image ([`super::desktop::a_desktop_machine_asking`]),
//! checks every frame: each, drawn by its damage, is read back before it is
//! shown and held to the same frame drawn whole over it, and a pixel they
//! differ in is said at error priority, with where it lies
//! ([`COMPOSITOR_DAMAGE_DIFFERS`]). A checked session must say none, and
//! count none differing. No signal switches it (the coordinator's ruling
//! of 2026-12-27, D-20261224-1421).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_journal::entry::FieldName;
use atomos_journal::message::compositor::{
    COMPOSITOR_DAMAGE_DIFFERS, COMPOSITOR_FRAME_STATISTICS, FRAME_RATE_FELL, FRAMES_PRESENTED,
};
use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::compositor::{self, CompositorEntry};
use super::desktop::{DIAGNOSTIC_RECORD, app_identifiers, until_logged_in};
use super::desktop_apps::opened;
use super::desktop_served::served;
use super::pointer::stopped;
use super::pooled::as_root;

/// What starts every line of the measurement.
pub(crate) const MEASURED: &str = "MEASURED 0155";

/// The compositor's process name, as the kernel cuts it to 15 bytes.
pub(crate) const COMMAND: &str = "atomos-composit";

/// The sentence typed, word by word, a key every [`KEY_GAP`].
const TYPED: [&str; 9] = [
    "the", "quick", "brown", "fox", "jumps", "over", "the", "lazy", "dog",
];

/// The time between two keys: a person typing fast.
const KEY_GAP: Duration = Duration::from_millis(120);

/// The field of an output's frame record ([`FRAMES_PRESENTED`]) that
/// counts the new frames it showed (`atomos_compositor::frame_record`,
/// written again here: this crate depends on none of the desktop's).
const PRESENTED: FieldName = FieldName::new("ATOMOS_FRAMES_PRESENTED");

/// The entries of the outputs' frame records and of their rates fallen
/// ([`FRAMES_PRESENTED`], [`FRAME_RATE_FELL`]) the compositors of this boot
/// said, oldest first, read by root through `port` with `root`'s key with
/// the count of frames presented ([`PRESENTED`]), which the compositor's
/// own fields leave out.
fn frame_records(port: u16, root: &Path) -> Vec<CompositorEntry> {
    let script = format!(
        "journalctl -q --no-pager --all -o json --output-fields=MESSAGE_ID,MESSAGE,_PID,{} -b \
         SYSLOG_IDENTIFIER={} MESSAGE_ID={} MESSAGE_ID={} || true",
        PRESENTED.word(),
        compositor::IDENTIFIER,
        atomos_journal::message::id(&FRAMES_PRESENTED),
        atomos_journal::message::id(&FRAME_RATE_FELL)
    );
    compositor::written_entries(&as_root(port, root, &script))
}

/// Each output's frame record, which the compositor says after its
/// statistics as it stops (roadmap M7.75): the first of [`FRAMES_PRESENTED`]
/// past the `before` the boot held, read again as the compositor's lines
/// come on the console. Liveness alone, since QEMU draws in software and
/// its speed is no measure -- the output counted the frames the session
/// drew, and each rate its compositor said fallen
/// ([`FRAME_RATE_FELL`]) is printed with the measurement.
fn the_frame_record(machine: &Machine, (port, root): (u16, &Path), before: usize) {
    let said = compositor::awaited(
        machine,
        (port, root),
        &[&FRAMES_PRESENTED],
        Timeout::Answer.duration(),
        |entries| entries.len() > before,
    );
    assert!(
        said.len() > before,
        "the compositor said no output's frame record as it stopped:\n{}",
        compositor::Listing(&said)
    );
    let records = frame_records(port, root);
    let record = compositor::of(&records, &FRAMES_PRESENTED)
        .into_iter()
        .nth(before)
        .unwrap_or_else(|| {
            panic!(
                "the frame record waited for is not read again:\n{}",
                compositor::Listing(&records)
            )
        });
    println!("{MEASURED}: frame record: {}", record.text);
    let presented = record
        .field(&PRESENTED)
        .first()
        .and_then(|count| count.parse::<u64>().ok());
    assert!(
        presented.is_some_and(|count| count > 0),
        "the output's frame record counted no frame the session drew: {record:?}"
    );
    for fell in compositor::of(&records, &FRAME_RATE_FELL)
        .into_iter()
        .filter(|fell| fell.pid == record.pid)
    {
        println!("{MEASURED}: rate fell: {}", fell.text);
    }
}

/// How many frame statistics the compositors of this boot said
/// ([`COMPOSITOR_FRAME_STATISTICS`]), as root reads them.
pub(crate) fn statistics_said(port: u16, root: &Path) -> usize {
    compositor::read_through(
        &|script| as_root(port, root, script),
        &[&COMPOSITOR_FRAME_STATISTICS],
    )
    .len()
}

/// The text of the compositor's frame statistics said after the `before`
/// the boot held ([`statistics_said`]) -- an earlier compositor of the boot,
/// stopped as a claim killed the workload, said its own -- read again as
/// the compositor's lines come on the console, within the answer's bound.
pub(crate) fn statistics_after(
    machine: &Machine,
    (port, root): (u16, &Path),
    before: usize,
) -> String {
    let said = compositor::awaited(
        machine,
        (port, root),
        &[&COMPOSITOR_FRAME_STATISTICS],
        Timeout::Answer.duration(),
        |entries| entries.len() > before,
    );
    said.get(before).map_or_else(
        || panic!("the compositor said no frame statistics after {before}"),
        |entry| entry.text.clone(),
    )
}

/// The session's frames on `machine` while every app of the kit, opened by
/// its name on the session bus, draws and a sentence is typed, its
/// compositor asked [`CHECK_EVERY_FRAME`](super::desktop::CHECK_EVERY_FRAME) at its start where `checked`
/// ([`super::desktop::a_desktop_machine_asking`]): the compositor's
/// statistics, printed, once it stopped. Where checked, no frame may
/// differ from it drawn whole. `ada` is logged in first
/// ([`until_logged_in`]); the compositor's entries are read by root
/// through `port` with `root`'s key.
pub(crate) fn frames_of_a_session(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    checked: bool,
) -> String {
    let _served = served(machine, port, root);
    until_logged_in(machine, port, key);
    // Every app of the kit opened by its name on the session bus, as a
    // launcher opens it -- the session starts none at login -- each window
    // drawn under the check, and still. Each start is the app's own, and the
    // later ones take longer: the check draws every frame twice on the
    // processor (about 3 s a frame on softpipe), which holds one of the
    // machine's two processors while each new window's first frames are
    // drawn.
    opened(port, key, &app_identifiers());
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the apps opened given ten seconds to draw and hold still; the event it should wait on instead: the compositor's line of each app's first frame, watched on the serial console as Machine::until_said waits"
    )]
    std::thread::sleep(Duration::from_secs(10));
    // Shown without the focus, every one, as windows apps show of their
    // own: the person takes the one shown last by Shift+Alt+Tab -- the
    // application least recently used, as such a window is -- and types
    // into it, as into the last opened when it took the focus by showing.
    machine
        .press_together(&["shift", "alt", "tab"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let started = Instant::now();
    for word in TYPED {
        for letter in word.chars() {
            machine
                .press(&[&letter.to_string()])
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            #[expect(
                clippy::disallowed_methods,
                reason = "human time: typing's pace: a person's gap between two keys, part of what the frames are measured under"
            )]
            std::thread::sleep(KEY_GAP);
        }
        machine
            .press(&["spc"])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        #[expect(
            clippy::disallowed_methods,
            reason = "human time: typing's pace: a person's gap between two keys, part of what the frames are measured under"
        )]
        std::thread::sleep(KEY_GAP);
    }
    println!("{MEASURED}: typed in {:?}", started.elapsed());
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the session given three seconds to draw what was typed; the event it should wait on instead: the compositor's line of the frame after the last key, watched on the serial console as Machine::until_said waits"
    )]
    std::thread::sleep(Duration::from_secs(3));
    // The screen as the session left it, kept in the workspace.
    let _ = machine.screen();
    let before = statistics_said(port, root);
    let records =
        compositor::read_through(&|script| as_root(port, root, script), &[&FRAMES_PRESENTED]).len();
    stopped(port, key);
    let statistics = statistics_after(machine, (port, root), before);
    println!("{MEASURED}: checked {checked}: {statistics}");
    the_frame_record(machine, (port, root), records);
    if checked {
        let differed = compositor::read_through(
            &|script| as_root(port, root, script),
            &[&COMPOSITOR_DAMAGE_DIFFERS],
        );
        assert!(
            differed.is_empty(),
            "a frame drawn by its damage differed from it drawn whole:\n{}",
            compositor::Listing(&differed)
        );
        assert!(
            statistics.contains(" 0 differing;"),
            "frames differed: {statistics}"
        );
        assert!(
            !statistics.contains(" 0 checked against them drawn whole"),
            "no frame was checked: {statistics}"
        );
    }
    statistics
}

/// Where the journal's cursor is kept between the two reads of
/// [`each_frame_s_record_while`], on the machine.
const CURSOR: &str = "/root/each-frame-s-record.cursor";

/// Each frame's record the session's compositor said while `shown` ran
/// (desktop-quality FL-15, roadmap M22.401), as the laptop's prepared run
/// takes them: its compositor's detail raised by the image's `diagnostics`
/// block ([`super::desktop::a_desktop_machine_raised`], decision 0352),
/// never switched while it runs; the records read from this boot's
/// diagnostic record ([`DIAGNOSTIC_RECORD`]) past the cursor of its last entry before
/// `shown` began (journalctl(1), `--cursor-file`) -- the span `shown` ran,
/// read by time -- by root (`root` its key, at `port`), by the
/// compositor's program and its name (the compositor's `frame_record`
/// module says why), each entry as `--output=json` writes it, and read from
/// its field by the fluidity harness's own reader of them. Liveness alone, since QEMU draws in
/// software and its speed is no measure: records were said, each frame
/// committed with its profile, and some shown at the blank their page flip
/// named.
pub(crate) fn each_frame_s_record_while(
    port: u16,
    root: &Path,
    shown: impl FnOnce(),
) -> Vec<atomos_compositor_interface::frame_record::Record> {
    let _ = as_root(
        port,
        root,
        &format!(
            "journalctl {DIAGNOSTIC_RECORD} -b -q --no-pager -n 1 -o cat --cursor-file={CURSOR}"
        ),
    );
    shown();
    let lines = as_root(
        port,
        root,
        &format!(
            "journalctl {DIAGNOSTIC_RECORD} -b -q --no-pager --output=json --all \
             --cursor-file={CURSOR} _EXE=/usr/lib/atomos/atomos-compositor --identifier={}",
            compositor::IDENTIFIER
        ),
    );
    let records = atomos_compositor_interface::frame_record::read_journal(&lines)
        .unwrap_or_else(|error| panic!("{}:\n{lines}", atomos_error::said(&error)));
    let committed: Vec<_> = records
        .iter()
        .filter(|record| record.submit_us.is_some())
        .collect();
    let shown = records
        .iter()
        .filter(|record| record.presented.is_some())
        .count();
    let missed = records
        .iter()
        .filter(|record| record.missed == Some(true))
        .count();
    println!(
        "{MEASURED}: each frame's record: {} said, {} committed, {shown} shown at their \
         flip's blank, {missed} past the blank they aimed at",
        records.len(),
        committed.len(),
    );
    assert!(
        !committed.is_empty(),
        "no frame committed was said:\n{lines}"
    );
    assert!(
        committed.iter().all(|record| record.profile.is_some()),
        "a frame committed without its profile:\n{lines}"
    );
    assert!(shown > 0, "no frame was said shown:\n{lines}");
    records
}
