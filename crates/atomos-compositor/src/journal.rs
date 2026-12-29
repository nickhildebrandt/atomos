// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The entry of an input device taken, with the two fields the hardware
//! test harness waits on (decision 0263, amendment of 2026-12-26), said
//! through atomos-journal's journal of the process, which speaks journald's
//! native protocol where the compositor's standard error is journald's
//! (decision 0256).
//!
//! A key the compositor reads is never a field of an entry (decision 0352):
//! xkbcommon's `Keysym` implements no field trait, so the lines that would
//! say one do not compile --
//!
//! ```compile_fail
//! use atomos_journal::entry::FieldName;
//! use atomos_journal::field::Field;
//! let key = xkbcommon::xkb::Keysym::from(xkbcommon::xkb::keysyms::KEY_a);
//! let _ = Field::new(FieldName::new("ATOMOS_KEY"), &key);
//! ```
//!
//! -- where the same lines with a technical text in its place compile (the
//! test `a_key_is_no_field_and_its_twin_of_technical_text_is`). A key's
//! number as the kernel counts it is a `u32`, which is a field: the
//! residual risk, held by review.

use atomos_journal::Priority;
use atomos_journal::entry::Entry;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::compositor::{INPUT_DEVICE_TAKEN, INPUT_NAME, INPUT_NODE};

/// Says that the session took the input device `name`, the kernel's
/// `system_name` (`eventN`): an entry of the catalogue's
/// `input-device-taken`, with the device's name and its event node,
/// `/dev/input/<system_name>`, as its fields (decision 0263, amendment of
/// 2026-12-26). Said each time libinput adds a device, never once for all:
/// a device made anew on a node another had is another device.
#[track_caller]
pub fn taken(name: &str, system_name: &str) {
    taken_to(name, system_name, &mut |entry| {
        atomos_journal::record(entry);
    });
}

/// The entry [`taken`] says, handed to `record`.
#[track_caller]
fn taken_to(name: &str, system_name: &str, record: &mut dyn FnMut(&Entry<'_>)) {
    let node = format!("/dev/input/{system_name}");
    let text = format!("the input device {name} ({system_name}) is the session's");
    record(
        &Entry::new(Priority::Info, &INPUT_DEVICE_TAKEN, &text).with(&[
            Field::new(INPUT_NAME, &Technical(name)),
            Field::new(INPUT_NODE, &Technical(&node)),
        ]),
    );
}

#[cfg(test)]
mod tests {
    use super::{taken, taken_to};

    /// A device taken is said as the catalogue's entry, which the hardware
    /// harness waits for: its identifier, the device's name and its node,
    /// each a field of journald's native protocol.
    ///
    /// Verifies: decision 0263's amendment of 2026-12-26. Technique:
    /// equivalence classes (one device). Oracle: the identifier and the
    /// field names as the catalogue's page writes them
    /// (docs/warnings/journal/README.md).
    #[test]
    fn a_device_taken_is_said_as_the_catalogue_s_entry() {
        taken("atomos hardware harness touchpad", "event21");
        let mut datagrams = Vec::new();
        taken_to(
            "atomos hardware harness touchpad",
            "event21",
            &mut |entry| {
                datagrams.push(entry.native("atomos-compositor"));
            },
        );
        let datagram = String::from_utf8(datagrams.concat()).expect("text");
        for field in [
            "PRIORITY=6\n",
            "MESSAGE_ID=1918cb869546f1472cfb23c0b4d873c7\n",
            "ATOMOS_INPUT_NAME=atomos hardware harness touchpad\n",
            "ATOMOS_INPUT_NODE=/dev/input/event21\n",
            "MESSAGE=the input device atomos hardware harness touchpad (event21) is the session's\n",
        ] {
            assert!(datagram.contains(field), "{field:?} in {datagram:?}");
        }
    }

    #[test]
    fn a_key_is_no_field_and_its_twin_of_technical_text_is() {
        // The compiling twin of the module's `compile_fail` example: the
        // key made, and a text stated technical in its place, so that the
        // example is refused for the key's type alone (stable rustdoc checks
        // no error's code).
        use atomos_journal::entry::FieldName;
        use atomos_journal::field::{Class, Field, Technical};
        let key = xkbcommon::xkb::Keysym::from(xkbcommon::xkb::keysyms::KEY_a);
        let field = Field::new(FieldName::new("ATOMOS_KEY"), &Technical("a"));
        assert_eq!(field.class(), Class::Technical);
        assert_eq!(key.raw(), xkbcommon::xkb::keysyms::KEY_a);
    }
}
