// SPDX-License-Identifier: Apache-2.0

//! The session road (D-20261227-1526-4, roadmap M22.709), booted under
//! QEMU: a desktop machine whose test image declares its daemon the
//! session's test agent (the fitting `road`), the compositor telling the
//! daemon alone what it shows, and the daemon opening the Calculator as a
//! person opens it -- Super, its name typed into the overview's search,
//! Return -- on a virtual keyboard: the window mapped and its first frame
//! presented said, the moments from Return to the overview closed, the
//! window mapped and its first frame printed and held in their order, and
//! what the app's unit holds read. Then the app ended, a program of the
//! daemon's killed while it holds the left Control down -- as a crash ends
//! one -- and the app opened again from cold, its moments printed too: the
//! Control held still would have turned the name typed into shortcuts, so
//! the opening shows the key let go. No speed is judged: the moments are
//! said for a measure to read.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machine, Machines, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::desktop::{a_desktop_machine_on_the_road, as_ada, until_logged_in};

/// The app the test opens: its id, and the name a person types for it.
const CALCULATOR: (&str, &str) = ("de.ts13.atomos.Calculator", "Calculator");

/// What the daemon said of an app it opened (docs/boot/testd.md, `open`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct AppOpening {
    /// The unit its window's client runs in.
    unit: String,
    /// From Return to the overview closed, in microseconds.
    closed: u64,
    /// From Return to the window mapped.
    mapped: u64,
    /// From Return to the window's first frame told presented.
    told_presented: u64,
    /// From Return to the window's first frame presented, by the
    /// compositor's presentation time.
    presented: u64,
    /// The proportional set size of the unit's processes, in KiB.
    pss_kib: u64,
    /// How many processes it was read of.
    processes: u32,
}

/// `line`, the daemon's answer to `open`, read: its fields after the id.
fn opening_read(line: &str, id: &str) -> AppOpening {
    let fields: Vec<&str> = line
        .strip_prefix(&format!("TESTD opened {id}\t"))
        .unwrap_or_else(|| panic!("the app was not opened: {line}"))
        .split('\t')
        .collect();
    let number = |at: usize| -> u64 {
        fields
            .get(at)
            .and_then(|field| field.parse().ok())
            .unwrap_or_else(|| panic!("field {at} of {line:?} is no number"))
    };
    AppOpening {
        unit: fields
            .first()
            .map_or_else(String::new, |unit| (*unit).to_owned()),
        closed: number(1),
        mapped: number(2),
        told_presented: number(3),
        presented: number(4),
        pss_kib: number(5),
        processes: u32::try_from(number(6)).expect("a count of processes"),
    }
}

/// The app `(id, name)` opened by the daemon on `machine`, as a person
/// opens it, and what it said of it. Its answer comes once each of the
/// daemon's waits ended, the longest a few minutes.
fn opened_by_typing(machine: &mut Machine, (id, name): (&str, &str)) -> AppOpening {
    let line = machine.told(
        &format!("open {id} {name}"),
        |said| answer_in(said, id),
        Timeout::Scenario.duration(),
    );
    opening_read(&line, id)
}

/// The daemon's whole answer to `open` of `id` in what the machine `said`,
/// from its word on: `TESTD opened <id>` or `TESTD opened failed <id>` and
/// what follows after a tab, wherever on its line the console's journal
/// put it (after the time and the daemon's name). A failure is an answer:
/// the wait ends on it at once, and [`opening_read`] fails with its text.
fn answer_in(said: &str, id: &str) -> Option<String> {
    word_in(
        said,
        &[
            format!("TESTD opened {id}\t"),
            format!("TESTD opened failed {id}\t"),
        ],
    )
}

/// The first whole line in what the machine `said` that holds one of the
/// daemon's `answers`, from that word on: wherever on its line the
/// console's journal put it, after the time and the daemon's name.
fn word_in(said: &str, answers: &[String]) -> Option<String> {
    said.split_inclusive('\n')
        .filter(|line| line.ends_with('\n'))
        .find_map(|line| {
            let line = line.trim_end_matches(['\r', '\n']);
            answers
                .iter()
                .find_map(|answer| line.find(answer.as_str()))
                .and_then(|at| line.get(at..))
                .map(str::to_owned)
        })
}

/// `opening`'s moments printed, and held in their order: the overview
/// told closed no later than the window told mapped, the window told mapped
/// no later than its first frame told presented, and the frame presented
/// no later than it was told -- each the order the compositor tells them
/// in, on one clock.
fn in_order(which: &str, opening: &AppOpening) {
    println!(
        "SPANS {which}: overview closed {} us, window mapped {} us, first frame presented {} us \
         (told at {} us) after Return; {} KiB in {} processes of {}",
        opening.closed,
        opening.mapped,
        opening.presented,
        opening.told_presented,
        opening.pss_kib,
        opening.processes,
        opening.unit
    );
    assert!(
        opening.closed <= opening.mapped
            && opening.mapped <= opening.told_presented
            && opening.presented <= opening.told_presented,
        "{which}: the moments are out of their order: {opening:?}"
    );
    assert!(
        opening.processes > 0 && opening.pss_kib > 0,
        "{which}: nothing held: {opening:?}"
    );
}

#[test]
fn an_app_is_opened_by_typing_its_name_as_a_person_does_and_again_once_it_ended() {
    let _machines = qemu::declared(Machines::of(
        1,
        crate::acceptance::desktop::MEMORY,
        Display::Vga,
    ));
    let at = workspace();
    let mut desktop = a_desktop_machine_on_the_road(&at).session();
    until_logged_in(&desktop.machine, desktop.port, &desktop.key);
    let first = opened_by_typing(&mut desktop.machine, CALCULATOR);
    in_order("first opening", &first);
    // Ended as a person's app ends, its unit stopped; opened again from
    // cold, a new window of its own.
    as_ada(
        desktop.port,
        &desktop.key,
        &format!("systemctl --user stop '{}'", first.unit),
        "the Calculator's unit could not be stopped",
    );
    // A program killed while its key is down: the kernel ends its
    // keyboard, and the session lets the key go.
    let abandoned = desktop.machine.told(
        "abandon leftctrl",
        |said| word_in(said, &["TESTD abandoned ".to_owned()]),
        Timeout::Scenario.duration(),
    );
    assert!(
        abandoned.starts_with("TESTD abandoned leftctrl\t"),
        "the key was not held and abandoned: {abandoned}"
    );
    let again = opened_by_typing(&mut desktop.machine, CALCULATOR);
    in_order("cold reopen", &again);
    assert_eq!(again.unit, first.unit, "the same app's unit");
}
