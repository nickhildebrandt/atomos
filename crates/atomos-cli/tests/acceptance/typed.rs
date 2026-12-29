// SPDX-License-Identifier: Apache-2.0

//! Keys typed on a desktop machine, and how far they came (roadmap M0.622):
//! a step that types and then finds its keys made nothing says how many key
//! events QEMU was told to send, how many the compositor read from the
//! seat's keyboards and how many it handed on to the client with the
//! keyboard's focus or to the input method that holds the keyboard -- so
//! that a red tells a key lost on its way into the machine from one the
//! compositor kept and from one the client dropped.
//!
//! The compositor counts only where its test image asked it to at its
//! start, `--count-keys` ([`super::desktop::COUNT_KEYS`]); it says its
//! counts since it started as the fields of `compositor-keys-counted`,
//! which are read by root ([`super::compositor::read_by_root`]), never from
//! the entry's words (decision 0256). Counts alone: no key is named, and a
//! shipped image never counts.

use std::path::Path;
use std::time::Duration;

use atomos_journal::entry::FieldName;
use atomos_journal::message::compositor::{COMPOSITOR_KEYS_COUNTED, KEYS_HANDED, KEYS_READ};
use atomos_testkit::qemu::{Cut, Machine};

use super::compositor::{CompositorEntry, read_by_root, try_awaited};

/// What a compositor had counted at a moment: its process, and the
/// presses and releases of keys it read and handed on since it started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Counted {
    /// The compositor's process: a compositor started anew counts from
    /// nought.
    pid: String,
    /// Read from the seat's keyboards.
    read: u64,
    /// Handed on to the client with the keyboard's focus or to the input
    /// method that holds the keyboard.
    handed: u64,
}

impl Counted {
    /// The counts `entry`, an instance of `compositor-keys-counted`, says
    /// in its fields; none where one is missing or no number.
    fn of(entry: &CompositorEntry) -> Option<Self> {
        let count = |name: &FieldName| entry.field(name).first()?.parse().ok();
        Some(Self {
            pid: entry.pid.clone(),
            read: count(&KEYS_READ)?,
            handed: count(&KEYS_HANDED)?,
        })
    }

    /// The last counts of `entries`, the compositor's entries of
    /// `compositor-keys-counted` oldest first.
    fn last(entries: &[CompositorEntry]) -> Option<Self> {
        entries
            .iter()
            .rev()
            .find(|entry| entry.is(&COMPOSITOR_KEYS_COUNTED))
            .and_then(Self::of)
    }
}

/// Keys pressed on a machine's keyboard: how many key events QEMU was told
/// to send, and what the compositor had counted before them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Typed {
    /// The presses and releases QEMU was told to send.
    sent: u64,
    /// The compositor's counts before the keys were pressed.
    before: Option<Counted>,
}

impl Typed {
    /// Each of `keys`, as QEMU names them, pressed once and let go, in
    /// order, on `machine` ([`Machine::press`]) -- two events each --,
    /// the compositor's counts read first by root through `port` with
    /// `root`'s key: none where it said none yet.
    ///
    /// # Panics
    ///
    /// Where root cannot log in to read the counts -- counts unknown are
    /// no counts from nought --, QEMU cannot be asked, or does not know a
    /// key.
    #[must_use]
    pub(crate) fn pressed(machine: &Machine, (port, root): (u16, &Path), keys: &[&str]) -> Self {
        let before = read_by_root(port, root, &[&COMPOSITOR_KEYS_COUNTED]).unwrap_or_else(|| {
            panic!("root could not log in to read the compositor's counts of keys before typing")
        });
        let before = Counted::last(&before);
        machine
            .press(keys)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        Self {
            sent: u64::try_from(keys.len()).map_or(u64::MAX, |keys| keys.saturating_mul(2)),
            before,
        }
    }

    /// Waits within `patience`, reading the compositor's counts as its
    /// entries come ([`try_awaited`]), until it has handed every key event
    /// QEMU was told to send on to the client with the keyboard's focus or
    /// to the input method that holds the keyboard.
    ///
    /// # Errors
    ///
    /// Where the wait ends first: how far the keys came by then, a
    /// sentence for the red -- how many key events QEMU was told to send,
    /// how many the compositor read and how many it handed on --, and,
    /// where QEMU ended or the machine halted, that and its last lines.
    pub(crate) fn handed_on(
        &self,
        machine: &Machine,
        (port, root): (u16, &Path),
        patience: Duration,
    ) -> Result<(), String> {
        let handed = |entries: &[CompositorEntry]| {
            Counted::last(entries).is_some_and(|after| self.since(&after).1 >= self.sent)
        };
        try_awaited(
            machine,
            (port, root),
            (&[&COMPOSITOR_KEYS_COUNTED], patience),
            handed,
        )
        .map(|_| ())
        .map_err(|(unheard, entries)| {
            let how_far = self.how_far_by(Counted::last(&entries).as_ref());
            match unheard.cut {
                Cut::Patience(_) => how_far,
                // Nothing more was coming: why, and where the machine stood.
                Cut::Ended | Cut::Halted => {
                    format!("{how_far}; {}", unheard.told("every key handed on"))
                }
            }
        })
    }

    /// The key events read and handed on since the keys were pressed, by
    /// the compositor's counts `after`: since its last counts before them
    /// where it is the same process, else since it started.
    fn since(&self, after: &Counted) -> (u64, u64) {
        self.before
            .as_ref()
            .filter(|before| before.pid == after.pid)
            .map_or((after.read, after.handed), |before| {
                (
                    after.read.saturating_sub(before.read),
                    after.handed.saturating_sub(before.handed),
                )
            })
    }

    /// How far the keys came, `after` the compositor's counts now.
    fn how_far_by(&self, after: Option<&Counted>) -> String {
        let sent = self.sent;
        let Some(after) = after else {
            return format!(
                "QEMU was told to send {sent} key event(s); the compositor said no count of \
                 keys (its test image asks for them by --count-keys)"
            );
        };
        let (read, handed) = self.since(after);
        format!(
            "QEMU was told to send {sent} key event(s); the compositor (process {}) read {read} \
             of them from the seat's keyboards and handed {handed} on to the client with the \
             keyboard's focus or to the input method that holds the keyboard",
            after.pid
        )
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use atomos_journal::message::compositor::{COMPOSITOR_KEYS_COUNTED, COMPOSITOR_SERVING};

    use super::{Counted, Typed};
    use crate::acceptance::compositor::written_entries;

    /// The compositor's entries as `journalctl --output=json` writes them:
    /// one of the keys counted for each of `counts`, its process, read and
    /// handed, beside another of its entries.
    fn written(counts: &[(&str, &str, &str)]) -> String {
        let id = atomos_journal::message::id(&COMPOSITOR_KEYS_COUNTED);
        let serving = atomos_journal::message::id(&COMPOSITOR_SERVING);
        let mut written = format!(
            "{{\"__MONOTONIC_TIMESTAMP\":\"1\",\"MESSAGE_ID\":\"{serving}\",\
             \"MESSAGE\":\"serving wayland-1 on Virtual-1\",\"_PID\":\"600\"}}\n"
        );
        for (pid, read, handed) in counts {
            let _ = writeln!(
                written,
                "{{\"__MONOTONIC_TIMESTAMP\":\"2\",\"MESSAGE_ID\":\"{id}\",\
                 \"MESSAGE\":\"keys counted\",\"_PID\":\"{pid}\",\
                 \"ATOMOS_COMPOSITOR_KEYS_READ\":\"{read}\",\
                 \"ATOMOS_COMPOSITOR_KEYS_HANDED\":\"{handed}\"}}"
            );
        }
        written
    }

    /// The last counts `written` holds.
    fn last(counts: &[(&str, &str, &str)]) -> Option<Counted> {
        Counted::last(&written_entries(&written(counts)))
    }

    /// Verifies: roadmap M0.622 (a red says how far its keys came).
    /// Technique: equivalence classes -- the keys read and handed by the
    /// compositor counted before, by one started since, by one that said
    /// nothing before, and no count at all; a count that is no number.
    /// Oracle: the counts by their fields (decision 0256), the difference
    /// of the same process's, a new process's whole.
    #[test]
    fn a_red_says_how_many_keys_were_sent_read_and_handed_on() {
        let typed = |before: Option<Counted>| Typed { sent: 24, before };
        let before = last(&[("600", "2", "2"), ("600", "4", "4")]);
        assert_eq!(
            before,
            Some(Counted {
                pid: "600".to_owned(),
                read: 4,
                handed: 4
            })
        );
        // The same compositor read every key and handed none on.
        let after = last(&[("600", "28", "4")]);
        assert_eq!(
            typed(before.clone()).how_far_by(after.as_ref()),
            "QEMU was told to send 24 key event(s); the compositor (process 600) read 24 of \
             them from the seat's keyboards and handed 0 on to the client with the keyboard's \
             focus or to the input method that holds the keyboard"
        );
        // One started since counts from nought: its counts are whole.
        let anew = last(&[("700", "6", "6")]);
        assert_eq!(
            typed(before).how_far_by(anew.as_ref()),
            "QEMU was told to send 24 key event(s); the compositor (process 700) read 6 of \
             them from the seat's keyboards and handed 6 on to the client with the keyboard's \
             focus or to the input method that holds the keyboard"
        );
        // One that had said no count before the keys.
        assert!(
            typed(None)
                .how_far_by(anew.as_ref())
                .contains("(process 700) read 6 of them"),
        );
        // No count said, or one that is no number: the red says so.
        assert_eq!(last(&[]), None);
        assert_eq!(last(&[("600", "many", "4")]), None);
        assert_eq!(
            typed(None).how_far_by(None),
            "QEMU was told to send 24 key event(s); the compositor said no count of keys (its \
             test image asks for them by --count-keys)"
        );
    }
}
