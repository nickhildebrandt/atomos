// SPDX-License-Identifier: GPL-3.0-or-later

//! The Sound Recorder's keys: one table of the kit's [`Shortcut`]s -- what
//! each does, the keys it takes, and the section and title the shortcuts
//! dialog shows it under (upstream's accelerators in `src/application.ts`
//! and its `data/ui/help-overlay.ui`). It is the program's `keys`: the kit
//! sets the application's accelerators from it and builds the shortcuts
//! dialog from it, so that neither can name a key the other does not (the
//! rulebook, R7.3). The common keys are in it with the kit's keys
//! (`Program::common_keys`), so that the dialog
//! shows them.
//!
//! A key has one row and one meaning. Upstream gives Space and Delete to
//! several actions each -- Space pauses or resumes a recording in progress
//! and plays or pauses a recorded one, Delete cancels the one or deletes
//! the other -- and GTK tried each in turn. Here each is a row without an
//! action, [`PLAY_PAUSE`] and [`DELETE`], which the window handles itself:
//! the recorder where a recording runs, else the row the focus is in, and
//! the key goes on to the focused widget where neither takes it
//! ([`crate::window::Window`]). F10 opens the main menu through the menu
//! button's own `primary` property, which GTK gives F10; upstream's
//! `win.open-primary-menu` changed a state that nothing read.
//!
//! The recording's keys act on the recording the focus is in: the row's
//! actions are found from the focus. A row being renamed leaves its seek
//! keys, `b` and `n`, to its name (D1), and the window leaves Space and
//! Delete to every text field.

use atomos_desktop_kit::shortcuts::Shortcut;

use crate::messages;

/// Space: pauses or resumes the recording in progress, or plays or pauses
/// the recording the focus is in.
pub const PLAY_PAUSE: Shortcut = Shortcut {
    action: None,
    keys: &["space"],
    section: messages::SECTION_GENERAL,
    title: messages::SHORTCUT_PLAY_PAUSE,
};

/// Delete: deletes the recording in progress, or the recording the focus
/// is in; a toast undoes either.
pub const DELETE: Shortcut = Shortcut {
    action: None,
    keys: &["Delete"],
    section: messages::SECTION_GENERAL,
    title: messages::SHORTCUT_DELETE,
};

/// Every key of the Sound Recorder, in the order of the shortcuts dialog.
pub static TABLE: [Shortcut; 16] = [
    Shortcut {
        action: Some("recorder.start"),
        keys: &["<Control>r"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_RECORD,
    },
    Shortcut {
        action: Some("recorder.stop"),
        keys: &["s"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_STOP,
    },
    PLAY_PAUSE,
    DELETE,
    Shortcut {
        action: Some("win.search"),
        keys: &["<Control>f"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_SEARCH,
    },
    Shortcut {
        action: None,
        keys: &["F10"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_MENU,
    },
    Shortcut {
        action: Some("app.preferences"),
        keys: &["<Control>comma"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_PREFERENCES,
    },
    Shortcut {
        action: Some("app.shortcuts"),
        keys: &["<Control>question"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_SHORTCUTS,
    },
    Shortcut {
        action: Some("app.commands"),
        keys: &[atomos_desktop_kit::commands::KEY],
        section: messages::SECTION_GENERAL,
        title: atomos_desktop_kit::translation::COMMANDS,
    },
    Shortcut {
        action: Some("app.help"),
        keys: &["F1"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_HELP,
    },
    Shortcut {
        action: Some("window.close"),
        keys: &["<Control>w"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_CLOSE_WINDOW,
    },
    Shortcut {
        action: Some("app.quit"),
        keys: &["<Control>q"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_QUIT,
    },
    Shortcut {
        action: Some("recording.seek-backward"),
        keys: &["b"],
        section: messages::SECTION_RECORDING,
        title: messages::SHORTCUT_SEEK_BACKWARD,
    },
    Shortcut {
        action: Some("recording.seek-forward"),
        keys: &["n"],
        section: messages::SECTION_RECORDING,
        title: messages::SHORTCUT_SEEK_FORWARD,
    },
    Shortcut {
        action: Some("recording.rename"),
        keys: &["F2"],
        section: messages::SECTION_RECORDING,
        title: messages::SHORTCUT_RENAME,
    },
    Shortcut {
        action: Some("recording.export"),
        keys: &["<Control>s"],
        section: messages::SECTION_RECORDING,
        title: messages::SHORTCUT_EXPORT,
    },
];
