// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-COMPOSITOR-12, REQ-COMPOSITOR-15. Technique: property. Oracle: invariant.
//! A tablet file and a stylus file of libwacom's (`<model>.tablet`,
//! `libwacom.stylus`), read by `atomos-drawing-tablets` through the one
//! key-file reader, as the crate's generator reads the release's files at
//! build time (§7: every parser boundary). The files come from libwacom's
//! release, taken in by hand and checked against its published digest;
//! the next release is anyone's contribution upstream. What is checked:
//!
//! - the reading ends in a description or an error that says a line of
//!   the text, never in a panic;
//! - a tablet read has a match, 26 buttons at most, each with a code of a
//!   pad's buttons, and 32 keys at most; its pad's mode groups hold only
//!   its buttons, each group's toggles among its buttons, and the mode
//!   after a toggle to the next below the group's modes;
//! - the tablet with libwacom's two generic styli makes a database or an
//!   error, and is found in it by its first match where its unique
//!   identifier is one a device's names.
//!
//! Checksums: none.

use atomos_drawing_tablets::database;
use atomos_drawing_tablets::pad::{self, Groups};
use atomos_drawing_tablets::{code, identity, stylus, tablet};

/// libwacom's generic pen and its eraser end, which a tablet that names no
/// styli takes.
const STYLI: &str = "\
[0x0:0xfffff]
Name=General Pen
Group=generic-with-eraser
PairedStylusIds=0x0:0xffffe;
Buttons=2
Type=General
IsGenericStylus=true

[0x0:0xffffe]
Name=General Pen Eraser
Group=generic-with-eraser
PairedStylusIds=0x0:0xfffff;
EraserType=Invert
Type=General
IsGenericStylus=true
";

/// Whether `line` is a line of `text`, counted from one.
fn of_text(line: usize, text: &str) -> bool {
    (1..=text.lines().count().max(1)).contains(&line)
}

/// One run: the bytes as a file's contents, which GLib reads as UTF-8.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match stylus::read(text) {
        Ok(_) | Err(stylus::Error::KeyFile(_)) => {}
        Err(stylus::Error::Refused { line, .. }) => {
            assert!(
                of_text(line, text),
                "a stylus's refusal names a line of the text"
            );
        }
    }
    let description = match tablet::read("t.tablet", text) {
        Ok(description) => description,
        Err(tablet::Error::KeyFile(_)) => return,
        Err(tablet::Error::Refused { line, .. }) => {
            assert!(
                of_text(line, text),
                "a tablet's refusal names a line of the text"
            );
            return;
        }
    };
    let read = description.tablet();
    assert!(!read.matches().is_empty(), "a tablet has a match");
    assert!(read.buttons().len() <= 26, "a pad's buttons are lettered");
    assert!(read.keys().len() <= 32, "libwacom's keys are 32 at most");
    for button in read.buttons() {
        assert!(
            code::is_pad_button(button.code()),
            "a button's code is a pad's"
        );
    }
    let count = u8::try_from(read.buttons().len()).expect("26 at most");
    if let Groups::Described(groups) = pad::groups(read) {
        for group in &groups {
            assert!(
                group.buttons().iter().all(|button| *button < count),
                "a group's buttons are the pad's"
            );
            for (toggle, target) in group.toggles() {
                assert!(
                    group.buttons().contains(toggle),
                    "a toggle is a button of its group"
                );
                if *target == tablet::Target::Next {
                    for current in 0..group.modes() {
                        assert!(
                            group.after(current, *toggle) < group.modes(),
                            "the next mode is one of the group's"
                        );
                    }
                }
            }
        }
    }
    let Ok(assembled) = database::assemble(&[("s.stylus", STYLI)], &[("t.tablet", text)]) else {
        return;
    };
    for each in assembled.tablets() {
        let first = &each.matches()[0];
        let looked_up = first
            .uniq()
            .is_none_or(|uniq| identity::uniq_of(uniq) == Some(uniq));
        if let (Some(bus), true) = (first.bus(), looked_up) {
            let found = assembled.tablet(
                Some(bus),
                first.vendor(),
                first.product(),
                first.name(),
                first.uniq(),
            );
            assert!(found.is_some(), "a tablet is found by its first match");
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
