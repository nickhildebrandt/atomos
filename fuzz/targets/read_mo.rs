// SPDX-License-Identifier: Apache-2.0

//! Verifies: R9.5. Technique: fuzz. Oracle: invariant.
//!
//! An MO file, read by `atomos-gettext` as the claim that a desktop
//! session's toolkit speaks its person's language reads the machine's
//! catalogues (roadmap M12.36; §7: every parser boundary). A catalogue on a
//! machine is a file any package or person with the right to write there
//! laid: the reading ends in a catalogue or a refusal, never in a panic, and
//! a catalogue read is written again as an MO file that reads back as the
//! same messages, each found by its key.

use atomos_gettext::{Catalogue, Entry, mo};

/// `entry` as an MO file a catalogue writes holds it: where it is the
/// header, the line of its first form that starts with `POT-Creation-Date:`
/// left out, as `msgfmt` leaves it out.
fn undated_header(mut entry: Entry) -> Entry {
    if entry.identifier.is_empty()
        && entry.context.is_none()
        && let Some(first) = entry.translations.first_mut()
    {
        let mut kept = String::new();
        let mut dropped = false;
        for line in first.split_inclusive('\n') {
            if !dropped && line.starts_with("POT-Creation-Date:") {
                dropped = true;
            } else {
                kept.push_str(line);
            }
        }
        *first = kept;
    }
    entry
}

/// One run: the file read -- each message's key once, in their order,
/// each message the one its key finds -- and a catalogue read written again
/// and read back, whole but for a message whose first form is empty, which
/// no MO file a catalogue writes holds.
fn exercise(data: &[u8]) {
    if let Ok(catalogue) = mo::read(data) {
        for (before, after) in catalogue
            .entries
            .iter()
            .zip(catalogue.entries.iter().skip(1))
        {
            assert!(
                before.key() < after.key(),
                "the keys in their order, each once"
            );
        }
        for entry in &catalogue.entries {
            let found = catalogue.find(entry.context.as_deref(), &entry.identifier);
            assert!(
                found.is_some_and(|found| std::ptr::eq(found, entry)),
                "every message is the one its key finds"
            );
        }
        let kept = Catalogue {
            entries: catalogue
                .entries
                .iter()
                .filter(|entry| {
                    entry
                        .translations
                        .first()
                        .is_some_and(|form| !form.is_empty())
                })
                .cloned()
                .map(undated_header)
                .collect(),
        };
        let again = mo::read(&catalogue.mo());
        assert_eq!(
            again.as_ref(),
            Ok(&kept),
            "a catalogue written reads back whole"
        );
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_mo: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
