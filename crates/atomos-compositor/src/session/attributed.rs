// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's part of the attribution of frames ([`crate::attribution`],
//! roadmap M22.426): switched on and off -- by the signal
//! [`super::ATTRIBUTION_SIGNAL`] in a session's loop --, its summaries
//! kept until the loop takes them, and each recorded in the journal as an
//! entry of the catalogue's `frames-attributed`.

use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::message::FRAMES_ATTRIBUTED;
use atomos_journal::{Journal, Priority};
use atomos_syscall_process::process::Signal;

use super::{Screen, Session};
use crate::attribution::Summary;

/// The signal that switches the attribution of frames on, and off again
/// ([`crate::attribution`]): what is sent to the compositor, as the person
/// whose session it is, to learn who draws -- a QEMU test of the desktop at
/// rest, or whoever reads a machine's journal.
pub const ATTRIBUTION_SIGNAL: Signal = Signal::USR2;

impl<S: Screen> Session<S> {
    /// Switches the attribution of frames on or off
    /// ([`crate::attribution`]), and says so; switched off, what it counted
    /// is said.
    pub fn set_attributing(&mut self, on: bool) {
        self.attributed.extend(self.desktop.set_attributing(on));
        let now = if on { "on" } else { "off" };
        self.said.push((
            Priority::Notice,
            format!("the attribution of frames to whom they are for is {now}"),
        ));
    }

    /// The attribution's summaries said since the last call, taken: each
    /// an entry of the catalogue's `frames-attributed`.
    pub fn take_attributed(&mut self) -> Vec<Summary> {
        std::mem::take(&mut self.attributed)
    }

    /// Each summary said since the last, taken and recorded in `journal`.
    pub(super) fn record_attributed(&mut self, journal: &mut impl Journal) {
        for summary in self.take_attributed() {
            record(journal, &summary);
        }
    }
}

/// `summary` said in `journal`: an entry of the catalogue's
/// `frames-attributed`, at debug priority, its counts in its fields.
fn record(journal: &mut impl Journal, summary: &Summary) {
    let message = summary.said();
    let fields = summary.fields();
    let fields: Vec<(FieldName, &str)> = fields
        .iter()
        .map(|(name, value)| (name.clone(), value.as_str()))
        .collect();
    journal.record(
        &Entry::new(Priority::Debug, &message)
            .of(&FRAMES_ATTRIBUTED)
            .with(&fields),
    );
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_journal::Journal;
    use atomos_journal::entry::Entry;

    use super::record;
    use crate::attribution::{Cause, Counted, Counts, Summary, Surface};

    /// A journal that keeps each entry as journald's native protocol takes
    /// it.
    struct Datagrams(Vec<String>);

    impl Journal for Datagrams {
        fn record(&mut self, entry: &Entry<'_>) {
            self.0
                .push(String::from_utf8_lossy(&entry.native("atomos-compositor")).into_owned());
        }
    }

    /// Verifies: M22.426. Technique: example. Oracle: specification (the
    /// catalogue's message and the native protocol).
    #[test]
    fn a_summary_is_said_as_an_entry_of_frames_attributed_at_debug_with_its_fields() {
        let summary = Summary {
            interval_us: 10_000_000,
            drawn: 3,
            unchanged: 1,
            surfaces: vec![Counted {
                surface: Surface {
                    client: "shell:panel".to_owned(),
                    surface: "xdg_toplevel wl_surface@3".to_owned(),
                },
                seen: true,
                counts: Counts {
                    commits: 1,
                    damage_drawn: 1,
                    ..Counts::default()
                },
            }],
            own: BTreeMap::from([(Cause::Scene, 2)]),
        };
        let mut journal = Datagrams(Vec::new());
        record(&mut journal, &summary);
        let [datagram] = journal.0.as_slice() else {
            panic!("one entry: {:?}", journal.0);
        };
        for field in [
            "PRIORITY=7\n".to_owned(),
            "MESSAGE_ID=996d947018984783ae239a1c3580746d\n".to_owned(),
            format!("MESSAGE={}\n", summary.said()),
            "ATOMOS_FRAMES_DRAWN=3\n".to_owned(),
            "ATOMOS_COMPOSITOR_SCENE=2\n".to_owned(),
            "ATOMOS_FRAME_SOURCE=client=shell:panel surface=xdg_toplevel_wl_surface@3 seen=1 \
             commits=1 damage-drawn=1 damage-unchanged=0 callback-drawn=0 \
             callback-unchanged=0\n"
                .to_owned(),
        ] {
            assert!(datagram.contains(&field), "{field} in {datagram}");
        }
    }
}
