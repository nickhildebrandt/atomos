// SPDX-License-Identifier: GPL-3.0-or-later

//! The Sound Recorder's keys: one table of what each does, the keys it
//! takes, and the section and title the shortcuts dialog shows it under
//! (upstream's accelerators in `src/application.ts` and its
//! `data/ui/help-overlay.ui`). The application's accelerators are set from
//! it, and the shortcuts dialog is built from it, so that neither can name a
//! key the other does not (the rulebook, R7.3).
//!
//! Upstream gives one key to several actions -- Space plays, pauses and
//! resumes, Delete deletes a recording in progress or a recorded one --
//! and its dialog shows each key once. So a row shown in the dialog names
//! one action and the keys it shows, and a row that only sets a key a shown
//! row already shows is not shown again. F10 opens the main menu through
//! the menu button's own `primary` property, which GTK gives F10; upstream's
//! `win.open-primary-menu` changed a state that nothing read.
//!
//! The recording's keys act on the recording the focus is in: the row's
//! actions are found from the focus.

use atomos_desktop_kit::shortcuts::{Item, Keys, Section};
use atomos_sound_recorder_model::text::Message;

use crate::messages::{self, translated};

/// What the shortcuts dialog shows of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shown {
    /// The section.
    pub section: Message,
    /// What it does.
    pub title: Message,
}

/// One key of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shortcut {
    /// The detailed action the keys activate, where an action carries them.
    pub action: Option<&'static str>,
    /// The keys, in GTK's accelerator syntax.
    pub keys: &'static [&'static str],
    /// How the dialog shows it; nothing where another row shows its keys.
    pub shown: Option<Shown>,
}

/// Every key of the Sound Recorder, in the order of the shortcuts dialog.
pub const TABLE: [Shortcut; 16] = [
    Shortcut {
        action: Some("recorder.start"),
        keys: &["<Control>r"],
        shown: Some(Shown {
            section: messages::SECTION_GENERAL,
            title: messages::SHORTCUT_RECORD,
        }),
    },
    Shortcut {
        action: Some("recorder.stop"),
        keys: &["s"],
        shown: Some(Shown {
            section: messages::SECTION_GENERAL,
            title: messages::SHORTCUT_STOP,
        }),
    },
    Shortcut {
        action: Some("recorder.pause"),
        keys: &["space"],
        shown: Some(Shown {
            section: messages::SECTION_GENERAL,
            title: messages::SHORTCUT_PLAY_PAUSE,
        }),
    },
    Shortcut {
        action: Some("recorder.resume"),
        keys: &["space"],
        shown: None,
    },
    Shortcut {
        action: Some("recording.play"),
        keys: &["space"],
        shown: None,
    },
    Shortcut {
        action: Some("recording.pause"),
        keys: &["space"],
        shown: None,
    },
    Shortcut {
        action: Some("recorder.cancel"),
        keys: &["Delete"],
        shown: Some(Shown {
            section: messages::SECTION_GENERAL,
            title: messages::SHORTCUT_DELETE,
        }),
    },
    Shortcut {
        action: Some("recording.delete"),
        keys: &["Delete"],
        shown: None,
    },
    Shortcut {
        action: None,
        keys: &["F10"],
        shown: Some(Shown {
            section: messages::SECTION_GENERAL,
            title: messages::SHORTCUT_MENU,
        }),
    },
    Shortcut {
        action: Some("app.shortcuts"),
        keys: &["<Control>question"],
        shown: Some(Shown {
            section: messages::SECTION_GENERAL,
            title: messages::SHORTCUT_SHORTCUTS,
        }),
    },
    Shortcut {
        action: Some("app.quit"),
        keys: &["<Control>q"],
        shown: Some(Shown {
            section: messages::SECTION_GENERAL,
            title: messages::SHORTCUT_QUIT,
        }),
    },
    Shortcut {
        action: Some("window.close"),
        keys: &["<Control>w"],
        shown: None,
    },
    Shortcut {
        action: Some("recording.seek-backward"),
        keys: &["b"],
        shown: Some(Shown {
            section: messages::SECTION_RECORDING,
            title: messages::SHORTCUT_SEEK_BACKWARD,
        }),
    },
    Shortcut {
        action: Some("recording.seek-forward"),
        keys: &["n"],
        shown: Some(Shown {
            section: messages::SECTION_RECORDING,
            title: messages::SHORTCUT_SEEK_FORWARD,
        }),
    },
    Shortcut {
        action: Some("recording.rename"),
        keys: &["F2"],
        shown: Some(Shown {
            section: messages::SECTION_RECORDING,
            title: messages::SHORTCUT_RENAME,
        }),
    },
    Shortcut {
        action: Some("recording.export"),
        keys: &["<Control>s"],
        shown: Some(Shown {
            section: messages::SECTION_RECORDING,
            title: messages::SHORTCUT_EXPORT,
        }),
    },
];

/// Sets every key of the table that an action carries on `application`.
pub fn set(application: &impl gtk::prelude::GtkApplicationExt) {
    for row in TABLE {
        if let Some(action) = row.action {
            application.set_accels_for_action(action, row.keys);
        }
    }
}

/// The shortcuts dialog's sections, in the user's language: the shown rows
/// of the table, a section where its first row is.
#[must_use]
pub fn sections() -> Vec<Section> {
    let mut sections: Vec<(Message, Vec<Item>)> = Vec::new();
    for row in TABLE {
        let Some(shown) = row.shown else { continue };
        let item = Item {
            title: translated(shown.title),
            keys: row.action.map_or_else(
                || Keys::Written(row.keys.join(" ")),
                |action| Keys::Action(action.to_owned()),
            ),
        };
        match sections
            .iter_mut()
            .find(|(section, _)| *section == shown.section)
        {
            Some((_, items)) => items.push(item),
            None => sections.push((shown.section, vec![item])),
        }
    }
    sections
        .into_iter()
        .map(|(section, items)| Section {
            title: translated(section),
            items,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::TABLE;

    /// The rows of the table that show `key`.
    fn showing(key: &str) -> usize {
        TABLE
            .iter()
            .filter(|row| row.shown.is_some() && row.keys.contains(&key))
            .count()
    }

    #[test]
    fn a_key_is_shown_once_however_many_actions_share_it() {
        for row in TABLE {
            for key in row.keys {
                // Closing the window is the kit's key, which upstream's
                // dialog did not show and which has no translated title.
                let expected = usize::from(*key != "<Control>w");
                assert_eq!(showing(key), expected, "{key}");
            }
        }
    }

    #[test]
    fn every_action_is_named_once() {
        let actions: Vec<&str> = TABLE.iter().filter_map(|row| row.action).collect();
        for action in &actions {
            assert_eq!(
                actions.iter().filter(|other| *other == action).count(),
                1,
                "{action}"
            );
        }
    }
}
