// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `src/application.ts`, `data/ui/help-overlay.ui`; ported to Rust as one
//! table the kit builds the accelerators and the shortcuts dialog from.
//!
//! The Sound Recorder's keys: one table of the kit's [`Shortcut`]s -- what
//! each does, the keys it takes, and the section and title the shortcuts
//! dialog shows it under (upstream's accelerators in `src/application.ts`
//! and its `data/ui/help-overlay.ui`). It is the program's `keys`: the kit
//! sets the application's accelerators from it and builds the shortcuts
//! dialog from it, so that neither can name a key the other does not (the
//! rulebook, R7.3). The keys every app has -- the shortcuts, the manual,
//! the main menu, the preferences, closing and quitting -- are the kit's
//! common rows (`shortcuts::common`), which the dialog lists first; the
//! Sound Recorder's own general keys join their section.
//!
//! A key has one row and one meaning. Upstream gives Space and Delete to
//! several actions each -- Space pauses or resumes a recording in progress
//! and plays or pauses a recorded one, Delete cancels the one or deletes
//! the other -- and GTK tried each in turn. Here each is a row without an
//! action, [`PLAY_PAUSE`] and [`DELETE`], which the window handles itself:
//! the recorder where a recording runs, else the row the focus is in, and
//! the key goes on to the focused widget where neither takes it
//! ([`crate::window::Window`]). F10 opens the main menu through the menu
//! button's own `primary` property, which GTK gives F10, and is the kit's
//! row; upstream's `win.open-primary-menu` changed a state that nothing
//! read.
//!
//! The recording's keys act on the recording the focus is in: the row's
//! actions are found from the focus. A row being renamed leaves its seek
//! keys, `b` and `n`, to its name (D1), and the window leaves Space and
//! Delete to every text field.

use atomos_desktop_kit::shortcuts::Shortcut;
use atomos_desktop_kit::translation::SECTION_GENERAL;

use crate::messages;

/// Space: pauses or resumes the recording in progress, or plays or pauses
/// the recording the focus is in.
pub const PLAY_PAUSE: Shortcut =
    Shortcut::focused(SECTION_GENERAL, messages::SHORTCUT_PLAY_PAUSE, &["space"]);

/// Delete: deletes the recording in progress, or the recording the focus
/// is in; a toast undoes either.
pub const DELETE: Shortcut =
    Shortcut::focused(SECTION_GENERAL, messages::SHORTCUT_DELETE, &["Delete"]);

/// The Sound Recorder's own keys, in the order of the shortcuts dialog,
/// after the kit's common rows.
pub static TABLE: [Shortcut; 9] = [
    Shortcut::action(
        SECTION_GENERAL,
        messages::SHORTCUT_RECORD,
        "recorder.start",
        &["<Control>r"],
    ),
    Shortcut::action(
        SECTION_GENERAL,
        messages::SHORTCUT_STOP,
        "recorder.stop",
        &["s"],
    ),
    PLAY_PAUSE,
    DELETE,
    Shortcut::action(
        SECTION_GENERAL,
        messages::SHORTCUT_SEARCH,
        "win.search",
        &["<Control>f"],
    ),
    Shortcut::action(
        messages::SECTION_RECORDING,
        messages::SHORTCUT_SEEK_BACKWARD,
        "recording.seek-backward",
        &["b"],
    ),
    Shortcut::action(
        messages::SECTION_RECORDING,
        messages::SHORTCUT_SEEK_FORWARD,
        "recording.seek-forward",
        &["n"],
    ),
    Shortcut::action(
        messages::SECTION_RECORDING,
        messages::SHORTCUT_RENAME,
        "recording.rename",
        &["F2"],
    ),
    Shortcut::action(
        messages::SECTION_RECORDING,
        messages::SHORTCUT_EXPORT,
        "recording.export",
        &["<Control>s"],
    ),
];
