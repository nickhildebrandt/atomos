// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's part of the attribution of frames ([`crate::attribution`],
//! roadmap M22.426): switched on and off with the compositor's debug
//! detail ([`Session::set_debug_detail`]), its summaries kept until the loop takes them, and each recorded in the journal as an
//! entry of the catalogue's `frames-attributed`.

use atomos_journal::entry::{Deferred, Entry, FieldName};
use atomos_journal::message::compositor::{COMPOSITOR_FRAME_ATTRIBUTION, FRAMES_ATTRIBUTED};
use atomos_journal::{Journal, Priority};

use super::{Screen, Session};
use crate::attribution::Summary;

impl<S: Screen> Session<S> {
    /// Switches the attribution of frames on or off
    /// ([`crate::attribution`]), and says so; switched off, what it counted
    /// is said.
    pub fn set_attributing(&mut self, on: bool) {
        self.attributed.extend(self.desktop.set_attributing(on));
        let now = if on { "on" } else { "off" };
        self.said.push(Deferred::new(
            Priority::Notice,
            &COMPOSITOR_FRAME_ATTRIBUTION,
            format!("the attribution of frames to whom they are for is {now}"),
        ));
    }

    /// The attribution's summaries said since the last call, taken: each
    /// an entry of the catalogue's `frames-attributed`.
    pub fn take_attributed(&mut self) -> Vec<Summary> {
        std::mem::take(&mut self.attributed)
    }

    /// Each summary said since the last, taken and recorded in `journal`.
    pub(super) fn record_attributed(&mut self, journal: &mut dyn Journal) {
        for summary in self.take_attributed() {
            record(journal, &summary);
        }
    }
}

/// `summary` said in `journal`: an entry of the catalogue's
/// `frames-attributed`, at debug priority, its counts in its fields.
fn record(journal: &mut dyn Journal, summary: &Summary) {
    let message = summary.said();
    let fields = summary.fields();
    let fields: Vec<(FieldName, &str)> = fields
        .iter()
        .map(|(name, value)| (name.clone(), value.as_str()))
        .collect();
    journal.record(&Entry::new(Priority::Debug, &FRAMES_ATTRIBUTED, &message).with(&fields));
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_journal::Journal;
    use atomos_journal::entry::Entry;
    use atomos_wayland::naming::{ClientName, ForeignName};
    use atomos_wayland_protocols::role::ShellRole;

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

    /// Verifies: M22.426, REQ-COMPOSITOR-4. Technique: example, a part of
    /// the shell and an app whose claim holds a line break and a forged
    /// field. Oracle: specification (the catalogue's message and the
    /// native protocol: a value with no line feed of its own is sent as
    /// `NAME=value` and a line feed, so that a line feed of a claim would
    /// end the field and begin another).
    #[test]
    fn a_summary_is_said_as_an_entry_of_frames_attributed_at_debug_with_its_fields() {
        let summary = Summary {
            interval_us: 10_000_000,
            drawn: 3,
            unchanged: 1,
            surfaces: vec![
                Counted {
                    surface: Surface {
                        client: ClientName::Role(ShellRole::Panel),
                        surface: "xdg_toplevel wl_surface@3".to_owned(),
                    },
                    seen: true,
                    counts: Counts {
                        commits: 1,
                        damage_drawn: 1,
                        ..Counts::default()
                    },
                },
                Counted {
                    surface: Surface {
                        client: ClientName::Claimed(ForeignName::new("a\nATOMOS_FORGED=1")),
                        surface: "xdg_toplevel wl_surface@4".to_owned(),
                    },
                    seen: false,
                    counts: Counts::default(),
                },
            ],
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
            "ATOMOS_FRAME_SOURCE=surface=xdg_toplevel_wl_surface@3 seen=1 commits=1 \
             damage-drawn=1 damage-unchanged=0 callback-drawn=0 callback-unchanged=0 \
             role=panel\n"
                .to_owned(),
            "ATOMOS_FRAME_SOURCE=surface=xdg_toplevel_wl_surface@4 seen=0 commits=0 \
             damage-drawn=0 damage-unchanged=0 callback-drawn=0 callback-unchanged=0 \
             claimed=\"a\\nATOMOS_FORGED=1\"\n"
                .to_owned(),
        ] {
            assert!(datagram.contains(&field), "{field} in {datagram}");
        }
    }
}
