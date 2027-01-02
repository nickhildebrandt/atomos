// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's part of the attribution of frames ([`crate::attribution`],
//! roadmap M22.426): switched on and off with the compositor's debug
//! detail ([`Session::set_debug_detail`]), its summaries kept until the
//! loop takes them, and each said in the journal at debug: its text a
//! constant ([`ATTRIBUTED`]), the summary in its fields (decision 0352).

use atomos_journal::message::compositor::COMPOSITOR_FRAME_ATTRIBUTION;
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
        self.said.push((
            Priority::Notice,
            &COMPOSITOR_FRAME_ATTRIBUTION,
            format!("the attribution of frames to whom they are for is {now}"),
        ));
    }

    /// The attribution's summaries said since the last call, taken: each
    /// an entry of the journal at debug.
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

/// What an entry of the attribution says, at debug, its counts in its
/// fields: the constant a reader of the diagnostic record finds it by
/// (`MESSAGE=`).
const ATTRIBUTED: &str = "frames attributed to whom they are for";

/// `summary` said in `journal`: an entry of [`ATTRIBUTED`], at debug where
/// the journal's detail is debug, its counts in its fields
/// ([`Summary::fields`]).
fn record(journal: &mut dyn Journal, summary: &Summary) {
    atomos_journal::debug_to(journal, ATTRIBUTED, || summary.fields());
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_journal::detail::Detail;
    use atomos_journal::{Detailed, Recording};
    use atomos_wayland::naming::{ClientName, ForeignName};
    use atomos_wayland_protocols::role::ShellRole;

    use super::{ATTRIBUTED, record};
    use crate::attribution::{Cause, Counted, Counts, Summary, Surface};

    /// Verifies: M22.426, REQ-COMPOSITOR-4, decision 0352. Technique:
    /// example, a part of the shell and an app whose claim holds a line
    /// break and a forged field, at debug and at the normal detail.
    /// Oracle: specification (a debug line of no catalogue's message, its text a constant
    /// and the summary in its fields, each surface's line personal detail
    /// and escaped, so that a line feed of a claim never begins a field of
    /// its own; nothing at the normal detail).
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
            left_out: 0,
            own: BTreeMap::from([(Cause::Scene, 2)]),
        };
        let mut quiet = Detailed {
            journal: Recording::default(),
            detail: Detail::Normal,
        };
        record(&mut quiet, &summary);
        assert!(
            quiet.journal.entries.is_empty(),
            "nothing at the normal detail"
        );
        let mut journal = Detailed {
            journal: Recording::default(),
            detail: Detail::Debug,
        };
        record(&mut journal, &summary);
        let [entry] = journal.journal.entries.as_slice() else {
            panic!("one entry: {:?}", journal.journal.entries);
        };
        assert_eq!(
            (
                entry.priority.word(),
                entry.message.map(|message| message.id),
                entry.text.as_str()
            ),
            ("debug", None, ATTRIBUTED)
        );
        let sources = [
            "surface=xdg_toplevel_wl_surface@3 seen=1 commits=1 damage-drawn=1 \
             damage-unchanged=0 callback-drawn=0 callback-unchanged=0 read=0 role=panel",
            "surface=xdg_toplevel_wl_surface@4 seen=0 commits=0 damage-drawn=0 \
             damage-unchanged=0 callback-drawn=0 callback-unchanged=0 read=0 \
             claimed=\"a\\nATOMOS_FORGED=1\"",
        ];
        for (name, value) in [
            ("ATOMOS_FRAMES_DRAWN", "3"),
            ("ATOMOS_COMPOSITOR_SCENE", "2"),
            ("ATOMOS_FRAME_SOURCE", sources[0]),
            ("ATOMOS_FRAME_SOURCE", sources[1]),
        ] {
            assert!(
                entry.fields.contains(&(name.to_owned(), value.to_owned())),
                "{name}={value} in {:?}",
                entry.fields
            );
        }
        assert_eq!(
            entry.personal,
            ["ATOMOS_FRAME_SOURCE", "ATOMOS_FRAME_SOURCE"]
        );
    }
}
