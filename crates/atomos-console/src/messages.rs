// SPDX-License-Identifier: GPL-3.0-or-later

//! Every message the program's own code shows, untranslated, as GNOME
//! Console 51.0 wrote it (`src/*.c`, `src/shortcuts-dialog.ui`) or as the
//! port adds it, and the one way a message is translated: looked up in the
//! program's domain, then filled.
//!
//! A message is the desktop's one message type, [`Message`] (CONTRIBUTING
//! §5d rule 28). The messages of the interface definitions are in
//! `data/ui/`; the model says nothing to a person, and its two refusals of
//! a command line are upstream's messages, listed here.

use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::translation;
use atomos_gettext::Message;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-console";

/// The context of a toast's text, upstream's.
const TOAST: &str = "toast-message";

/// The context of the shortcuts dialog's titles, upstream's.
const SHORTCUTS: &str = "shortcut window";

/// The program's name, and the window's title where no program has set
/// one.
pub const CONSOLE: Message = Message::new("Console");
/// The program's sentence, its desktop entry's comment.
pub const SUMMARY: Message = Message::new("Terminal Emulator");
/// The primary menu's item that shows the about dialog.
pub const ABOUT: Label = Label::new("_About Console");

/// A tab's title where its program has set none, `%i` its number.
pub const TAB: Message = Message::new("Tab %i");
/// The banner of a tab whose shell has ended.
pub const EXITED: Message = Message::new("<b>Read Only</b> \u{2014} Command exited");
/// The banner of a tab whose shell has ended other than well, `%i` its
/// exit status as the shell says it.
pub const EXITED_WITH: Message =
    Message::new("<b>Read Only</b> \u{2014} Command exited with code %i");
/// The banner of a tab whose shell could not be started, `%s` why.
pub const FAILED_TO_START: Message = Message::new("<b>Failed to start</b> \u{2014} %s");
/// The tooltip over a link, `%s` its address.
pub const CTRL_CLICK: Message = Message::new("Ctrl-click to open:\n%s");

/// The toast where a link could not be opened.
pub const LINK_FAILED: Message = Message::in_context(TOAST, "Couldn't Open Link");
/// The toast where the clipboard could not be read.
pub const PASTE_FAILED: Message = Message::in_context(TOAST, "Couldn't Paste Text");
/// The toast where the folder could not be shown.
pub const FOLDER_FAILED: Message = Message::in_context(TOAST, "Couldn't Open Folder");

/// The paste dialog's heading.
pub const PASTE_HEADING: Message =
    Message::new("You are pasting a command that runs as an administrator");
/// Its body, `%s` the text.
pub const PASTE_BODY: Message = Message::new("Make sure you know what the command does:\n%s");
/// Its button that pastes.
pub const PASTE: Label = Label::new("_Paste");
/// The button of a dialog that does nothing.
pub const CANCEL: Label = Label::new("_Cancel");

/// The close dialog's heading over a window.
pub const CLOSE_WINDOW_HEADING: Message = Message::new("Close Window?");
/// Its body.
pub const CLOSE_WINDOW_BODY: Message = Message::counted(
    "A command is still running, closing this window will kill it and may lead to unexpected outcomes",
    "Some commands are still running, closing this window will kill them and may lead to unexpected outcomes",
);
/// The close dialog's heading over a tab.
pub const CLOSE_TAB_HEADING: Message = Message::new("Close Tab?");
/// Its body.
pub const CLOSE_TAB_BODY: Message = Message::counted(
    "A command is still running, closing this tab will kill it and may lead to unexpected outcomes",
    "Some commands are still running, closing this tab will kill them and may lead to unexpected outcomes",
);
/// The list of the commands still running, as a screen reader names it.
pub const PROCESS_LIST: Message = Message::new("Process list");
/// The close dialog's button that closes.
pub const CLOSE: Label = Label::new("C_lose");

/// The preferences' custom font where none is chosen.
pub const NO_FONT: Message = Message::new("No Font Set");
/// The zoom's level in the primary menu, `%s` the percentage (upstream's
/// `%i%%`, its number written in the reader's digits here).
pub const PERCENT: Message = Message::new("%s%%");

/// The option `--version` (new in the port: upstream's has no text).
pub const OPTION_VERSION: Message = Message::new("Print version information and exit");
/// The option `--working-directory`.
pub const OPTION_DIRECTORY: Message = Message::new("Set the working directory");
/// Its value's name.
pub const OPTION_DIRECTORY_VALUE: Message = Message::new("DIRNAME");
/// The option `--title`.
pub const OPTION_TITLE: Message = Message::new("Set the initial window title");
/// Its value's name.
pub const OPTION_TITLE_VALUE: Message = Message::new("TITLE");
/// The option `--tab` (new in the port: upstream's has no text).
pub const OPTION_TAB: Message = Message::new("Open a tab in the window last used");
/// The option `--command`, which the model takes off the command line.
pub const OPTION_COMMAND: Message =
    Message::new("Execute the argument to this option inside the terminal");
/// Its value's name.
pub const OPTION_COMMAND_VALUE: Message = Message::new("COMMAND");
/// `--command` without its value (the model's refusal).
pub const MISSING_COMMAND: Message = Message::new("Missing argument for --command");
/// `--command` beside the words of `-e` or `--` (the model's refusal).
pub const BOTH_COMMANDS: Message =
    Message::new("Cannot use both --command and positional parameters");

/// The shortcuts dialog's sections, upstream's.
pub const SECTION_APPLICATION: Message = Message::in_context(SHORTCUTS, "Application");
/// The terminal's keys.
pub const SECTION_TERMINAL: Message = Message::in_context(SHORTCUTS, "Terminal");
/// The tabs' keys.
pub const SECTION_TABS: Message = Message::in_context(SHORTCUTS, "Tabs");
/// The window's keys.
pub const SECTION_WINDOW: Message = Message::in_context(SHORTCUTS, "Window");
/// `win.new-window`.
pub const SHORTCUT_NEW_WINDOW: Label = Label::in_context(SHORTCUTS, "New Window");
/// `app.quit` (new in the port's dialog).
pub const SHORTCUT_QUIT: Label = Label::in_context(SHORTCUTS, "Quit");
/// `app.preferences` (new in the port's dialog: upstream's item 39).
pub const SHORTCUT_PREFERENCES: Label = Label::in_context(SHORTCUTS, "Preferences");
/// `app.shortcuts` (new in the port's dialog).
pub const SHORTCUT_SHORTCUTS: Label = Label::in_context(SHORTCUTS, "Keyboard Shortcuts");
/// `win.find`.
pub const SHORTCUT_FIND: Label = Label::in_context(SHORTCUTS, "Find");
/// `term.copy`.
pub const SHORTCUT_COPY: Label = Label::in_context(SHORTCUTS, "Copy");
/// `term.paste`.
pub const SHORTCUT_PASTE: Label = Label::in_context(SHORTCUTS, "Paste");
/// `app.zoom-in` (new in the port's dialog: upstream's item 39).
pub const SHORTCUT_ZOOM_IN: Label = Label::in_context(SHORTCUTS, "Enlarge Text");
/// `app.zoom-out` (new in the port's dialog).
pub const SHORTCUT_ZOOM_OUT: Label = Label::in_context(SHORTCUTS, "Shrink Text");
/// `app.zoom-normal` (new in the port's dialog).
pub const SHORTCUT_ZOOM_NORMAL: Label = Label::in_context(SHORTCUTS, "Reset Size");
/// `win.new-tab`.
pub const SHORTCUT_NEW_TAB: Label = Label::in_context(SHORTCUTS, "New Tab");
/// `win.close-tab`.
pub const SHORTCUT_CLOSE_TAB: Label = Label::in_context(SHORTCUTS, "Close Tab");
/// `overview.open`.
pub const SHORTCUT_SHOW_ALL_TABS: Label = Label::in_context(SHORTCUTS, "Show All Tabs");
/// libadwaita's next tab.
pub const SHORTCUT_NEXT_TAB: Label = Label::in_context(SHORTCUTS, "Next Tab");
/// libadwaita's previous tab.
pub const SHORTCUT_PREVIOUS_TAB: Label = Label::in_context(SHORTCUTS, "Previous Tab");
/// libadwaita's move to the left.
pub const SHORTCUT_MOVE_LEFT: Label = Label::in_context(SHORTCUTS, "Move Tab Left");
/// libadwaita's move to the right.
pub const SHORTCUT_MOVE_RIGHT: Label = Label::in_context(SHORTCUTS, "Move Tab Right");
/// Alt+1 to Alt+9, libadwaita's.
pub const SHORTCUT_SWITCH_TAB: Label = Label::in_context(SHORTCUTS, "Switch to Tab 1\u{2013}9");
/// Alt+0, libadwaita's.
pub const SHORTCUT_SWITCH_TAB_10: Label = Label::in_context(SHORTCUTS, "Switch to Tab 10");
/// `win.fullscreen`.
pub const SHORTCUT_FULLSCREEN: Label = Label::in_context(SHORTCUTS, "Fullscreen");

/// Every label of the program's own -- a button's, a dialog's response,
/// a menu's entry, a toast's or a banner's button -- marked so in its
/// translations, whose catalogues end it in no ellipsis in any language
/// (the desktop's rulebook, R23.6); the shortcuts' names are
/// [`crate::application::PROGRAM`]'s.
pub const LABELS: [Label; 4] = [ABOUT, CANCEL, PASTE, CLOSE];

/// Every message of the program's own code, in the order the template
/// lists them.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![
        CONSOLE,
        SUMMARY,
        ABOUT.message(),
        TAB,
        EXITED,
        EXITED_WITH,
        FAILED_TO_START,
        CTRL_CLICK,
        LINK_FAILED,
        PASTE_FAILED,
        FOLDER_FAILED,
        PASTE_HEADING,
        PASTE_BODY,
        PASTE.message(),
        CANCEL.message(),
        CLOSE_WINDOW_HEADING,
        CLOSE_WINDOW_BODY,
        CLOSE_TAB_HEADING,
        CLOSE_TAB_BODY,
        PROCESS_LIST,
        CLOSE.message(),
        NO_FONT,
        PERCENT,
        OPTION_VERSION,
        OPTION_DIRECTORY,
        OPTION_DIRECTORY_VALUE,
        OPTION_TITLE,
        OPTION_TITLE_VALUE,
        OPTION_TAB,
        OPTION_COMMAND,
        OPTION_COMMAND_VALUE,
        MISSING_COMMAND,
        BOTH_COMMANDS,
        SECTION_APPLICATION,
        SHORTCUT_NEW_WINDOW.message(),
        SHORTCUT_QUIT.message(),
        SHORTCUT_PREFERENCES.message(),
        SHORTCUT_SHORTCUTS.message(),
        SECTION_TERMINAL,
        SHORTCUT_FIND.message(),
        SHORTCUT_COPY.message(),
        SHORTCUT_PASTE.message(),
        SHORTCUT_ZOOM_IN.message(),
        SHORTCUT_ZOOM_OUT.message(),
        SHORTCUT_ZOOM_NORMAL.message(),
        SECTION_TABS,
        SHORTCUT_NEW_TAB.message(),
        SHORTCUT_CLOSE_TAB.message(),
        SHORTCUT_SHOW_ALL_TABS.message(),
        SHORTCUT_NEXT_TAB.message(),
        SHORTCUT_PREVIOUS_TAB.message(),
        SHORTCUT_MOVE_LEFT.message(),
        SHORTCUT_MOVE_RIGHT.message(),
        SHORTCUT_SWITCH_TAB.message(),
        SHORTCUT_SWITCH_TAB_10.message(),
        SECTION_WINDOW,
        SHORTCUT_FULLSCREEN.message(),
    ]
}

/// `message`, translated and filled with `values`.
#[must_use]
pub fn translated<S: AsRef<str>>(message: Message, values: &[S]) -> String {
    atomos_gettext::filled(&translation::message(DOMAIN, &message), values)
}

/// `message` in the form `count` chooses, translated and filled with
/// `values`.
#[must_use]
pub fn counted<S: AsRef<str>>(message: Message, count: u64, values: &[S]) -> String {
    atomos_gettext::filled(&translation::counted(DOMAIN, &message, count), values)
}

/// What a translator is told of `message`: what its placeholder stands
/// for.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        TAB => Some("Translators: %i is the number of the tab, as in \"Tab 3\"."),
        FAILED_TO_START => Some(
            "Translators: <b> </b> marks the text as bold, ensure they are matched please! %s is why the command could not be started.",
        ),
        EXITED => {
            Some("Translators: <b> </b> marks the text as bold, ensure they are matched please!")
        }
        EXITED_WITH => Some(
            "Translators: <b> </b> marks the text as bold, ensure they are matched please! %i is the exit status the shell would give, as in \"code 1\".",
        ),
        CTRL_CLICK => Some("Translators: %s is the address of the link under the pointer."),
        PASTE_BODY => Some("Translators: %s is the text being pasted."),
        PERCENT => Some("Translators: %s is the text's size as a percentage, as in \"120%\"."),
        _ => None,
    }
}
