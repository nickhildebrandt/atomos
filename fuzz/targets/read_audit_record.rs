// SPDX-License-Identifier: Apache-2.0

//! A line of the kernel's log as atomos-test-world's one reader of the
//! audit record reads it -- the test daemon in a machine's journal, from
//! the kernel's transport and from the audit transport, whose message a
//! program's own text may fill; the harness on its serial line, a console
//! anything in the guest may write to (roadmap M4.97; CONTRIBUTING.md 7:
//! every parser boundary). A line of tab-separated fields is read as the
//! audit transport's entry too -- its type, serial, time and message. What is checked: it reads, says it is no record, or
//! refuses, never panics; a record read keeps its stamp in its refusal's
//! words; a refusal's profile, operation and name are its fields'; a
//! declared refusal of a refusal's own three is that refusal; every
//! refusal is said under its profile; and the runs of serials missing from
//! those read hold none of them, in order.

use std::collections::BTreeSet;

use atomos_test_world::console::without_escapes;
use atomos_test_world::refusal::{
    Console, Fields, Provoked, Record, by_profile, kernel_s_text, looks_like_a_refusal, lost,
    missing,
};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut serials = BTreeSet::new();
    let mut refusals = Vec::new();
    // The whole input as a serial line: its lines the kernel's or not, what
    // fails it said; and no escape left once taken out.
    let console = Console::read(text);
    let _ = console.failures();
    assert!(!without_escapes(text).contains('\u{1b}'), "an escape left");
    for line in text.lines() {
        if let Some(kernel_s) = kernel_s_text(line) {
            assert!(console.kernel, "a kernel's line read and not counted");
            let _ = Record::printed(&kernel_s).map(|record| record.map(|record| record.refusal()));
        }
        // The audit transport's entry: type, serial, time and message.
        let mut fields = line.splitn(4, '\t');
        if let (Some(kind), Some(serial), Some(time), Some(message)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
            && let Ok(record) = Record::journalled(kind, serial, time, message)
        {
            assert_eq!(
                serial.parse::<u64>().ok(),
                Some(record.stamp.serial),
                "the serial read back"
            );
            let _ = record.refusal();
        }
        let _ = lost(line);
        let _ = looks_like_a_refusal(line);
        let _ = Fields::read(line);
        let Some(Ok(record)) = Record::printed(line) else {
            continue;
        };
        serials.insert(record.stamp.serial);
        let Ok(Some(refusal)) = record.refusal() else {
            continue;
        };
        assert!(refusal.said().ends_with(&record.stamp.to_string()));
        let fields = &refusal.fields;
        assert_eq!(
            refusal.operation(),
            fields.first_named("operation").unwrap_or("-")
        );
        assert_eq!(refusal.name(), fields.first_named("name"));
        let own = Provoked {
            profile: refusal.profile().to_owned(),
            operation: refusal.operation().to_owned(),
            name: refusal.name().map(str::to_owned),
        };
        assert!(refusal.is(&own), "a refusal is not its own declaration");
        refusals.push(refusal);
    }
    let said = by_profile(&refusals);
    for refusal in &refusals {
        assert!(said.contains(&refusal.said()), "a refusal is not said");
    }
    let runs = missing(&serials);
    let mut before = 0;
    for run in &runs {
        assert!(*run.start() > before && run.start() <= run.end());
        assert!(serials.range(run.clone()).next().is_none());
        before = *run.end();
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_audit_record: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
