// SPDX-License-Identifier: GPL-3.0-or-later

//! A line for the journal, as every atomos program inside an image says one
//! (§5d rule 27): through atomos-journal's journal of the process, which
//! speaks journald's native protocol where the compositor's standard error
//! is journald's (decision 0256). The compositor's one place that writes
//! them: a line said now by [`say`], one a part made earlier -- the
//! session's between two turns, the lock's record's -- by [`said`], from
//! the place that made it.

use atomos_journal::Priority;
use atomos_journal::entry::{Deferred, Entry};
use atomos_journal::message::{INPUT_DEVICE_TAKEN, INPUT_NAME, INPUT_NODE};

/// Says `text` to the journal at `priority`, through the process's journal
/// (decision 0256), from the line that calls it: each of its lines a line
/// of the journal's where it is written as text.
#[track_caller]
pub fn say(priority: Priority, text: &str) {
    atomos_journal::say(priority, text);
}

/// Says `line`, made earlier, through the process's journal, from the line
/// of the source that made it (decision 0256): a part that gathers its
/// lines hands them over as made, and each spends its own share of the
/// journal's limit.
pub fn said(line: &Deferred) {
    atomos_journal::record(&line.entry());
}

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
        &Entry::new(Priority::Info, &text)
            .of(&INPUT_DEVICE_TAKEN)
            .with(&[(INPUT_NAME, name), (INPUT_NODE, &node)]),
    );
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_journal::entry::Deferred;

    use super::{said, say, taken, taken_to};

    #[test]
    fn a_line_is_said_through_the_process_s_journal() {
        // What the journal makes of it is atomos-journal's to prove; here,
        // it is said on the test's standard error, which the runner keeps,
        // and nothing fails.
        say(Priority::Info, "the compositor serves");
        said(&Deferred::new(Priority::Info, "the compositor served"));
    }

    /// A device taken is said as the catalogue's entry, which the hardware
    /// harness waits for: its identifier, the device's name and its node,
    /// each a field of journald's native protocol.
    ///
    /// Verifies: decision 0263's amendment of 2026-12-26. Technique:
    /// equivalence classes (one device). Oracle: the identifier and the
    /// field names as the catalogue's page writes them
    /// (docs/modules/journal.md).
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
}
