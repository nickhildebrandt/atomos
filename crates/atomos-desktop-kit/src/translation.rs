// SPDX-License-Identifier: Apache-2.0

//! An app's messages, translated by the C library in the app's own domain
//! -- the way GtkBuilder translates every `translatable="yes"` string of an
//! interface definition whose `<interface domain="...">` names it -- so that
//! the code and the interface definitions are translated one way, from one
//! MO file.
//!
//! Nothing here sets the locale: GTK does, in `gtk_init`, from the
//! environment, and a call of `setlocale(3)` while other threads run is
//! undefined. The domain is bound by `atomos-textdomain`, atomos's own
//! binding of the C library's two calls (decision 0120). Every lookup
//! names its domain, so no process-wide `textdomain(3)` is needed either,
//! and two crates in one process cannot take each other's.
//!
//! A message's placeholders are `printf`'s, as upstream's are, so that a
//! message taken over keeps every translation; they are filled after the
//! lookup by `atomos_gettext::filled`, the one filler of the desktop.
//!
//! A catalogue whose plural rule does not read is the one the C library
//! would read with the Germanic rule in its place, which is not the
//! language's: its counted messages are said in English, and the journal
//! says why once for the catalogue, at warning, as it says a catalogue
//! not bound.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use adw::prelude::*;
use atomos_attribution::Licence;
use atomos_gettext::{Message, Translation, plural};
use atomos_journal::message::desktop::APP_TRANSLATIONS_NOT_BOUND;

use crate::label::Label;

/// The title of the shortcuts dialog the kit shows for every app.
pub const SHORTCUTS: &str = "Keyboard Shortcuts";

/// The message whose translation names the language's translators, as in
/// every GNOME program: the message itself where nobody is named.
pub const TRANSLATOR_CREDITS: &str = "translator-credits";

/// What `--help` says of the option `--version`, which the kit gives every
/// app (`program::application`).
pub const OPTION_VERSION: Message = Message::new("Print version information and exit");

/// The context of the shortcuts dialog's common rows, as GNOME's apps give
/// their shortcuts window's messages, so that their catalogues' translations
/// apply.
const SHORTCUT_WINDOW: &str = "shortcut window";

/// The shortcuts dialog's section of the keys every app has
/// (`shortcuts::common`), where an app's own general keys follow them.
pub const SECTION_GENERAL: Message = Message::in_context(SHORTCUT_WINDOW, "General");

/// The shortcuts dialog's row of `app.quit`. The common rows are worded
/// as most of GNOME's apps the desktop ports word them, one wording per
/// action.
pub const SHORTCUT_QUIT: Label = Label::in_context(SHORTCUT_WINDOW, "Quit");

/// The row of the close action of an app whose window holds one document.
pub const SHORTCUT_CLOSE_WINDOW: Label = Label::in_context(SHORTCUT_WINDOW, "Close Window");

/// The row of the close action of a tabbed app, which closes the tab and
/// the window with its last.
pub const SHORTCUT_CLOSE_TAB: Label = Label::in_context(SHORTCUT_WINDOW, "Close Tab");

/// The row of `app.shortcuts`.
pub const SHORTCUT_SHORTCUTS: Label = Label::in_context(SHORTCUT_WINDOW, "Keyboard Shortcuts");

/// The row of `app.help`.
pub const SHORTCUT_HELP: Label = Label::in_context(SHORTCUT_WINDOW, "Show Help");

/// The row of `app.preferences`, where the app has preferences.
pub const SHORTCUT_PREFERENCES: Label = Label::in_context(SHORTCUT_WINDOW, "Show Preferences");

/// The row of F10, which opens the window's primary menu: GTK's key, which
/// no action carries.
pub const SHORTCUT_MAIN_MENU: Label = Label::in_context(SHORTCUT_WINDOW, "Main Menu");

/// The primary menu's item that shows the preferences (R23.2).
pub const MENU_PREFERENCES: Label = Label::new("_Preferences");

/// The primary menu's item that shows the keyboard shortcuts.
pub const MENU_SHORTCUTS: Label = Label::new("_Keyboard Shortcuts");

/// The primary menu's item that opens the app's page of the manual.
pub const MENU_HELP: Label = Label::new("_Help");

/// What the about dialog says of every app after its summary (R23.12).
pub const PART_OF: Message = Message::new("Part of the atomos Desktop.");

/// The about dialog's notice of the app's own licence: GPL-3.0 §0's
/// "Appropriate Legal Notices", its text linked where the machine keeps
/// it.
pub const NO_WARRANTY: Message = Message::new(
    "This program comes with absolutely no warranty. You may share and change it under the terms of the <a href=\"%1$s\">%2$s</a>.",
);

/// The legal notice of the upstream project an app ports: its licence, and
/// that the port is a modified version, when, and under which licence
/// (GPL-3.0 §5(a)).
pub const UPSTREAM_LICENCE: Message = Message::new(
    "Licensed under the <a href=\"%1$s\">%2$s</a>. The atomos Desktop changed it in %3$s, and the changed version is licensed under the <a href=\"%4$s\">%5$s</a>.",
);

/// The legal notice of a library an app links.
pub const LIBRARY_LICENCE: Message =
    Message::new("Its licences and authors are named in <a href=\"%s\">its copyright file</a>.");

/// The heading of the credits of the upstream project's authors.
pub const AUTHORS_OF: Message = Message::new("Authors of %s");

/// The heading of the legal notice of an upstream project the app follows
/// at a commit, by the day it was committed: a person is never shown a
/// commit's digits (the rulebook, R23.12). One followed at a release is
/// headed by its name and the release, `GNOME Calculator 51.1`, as GNOME's
/// own about dialogs head it.
pub const DEVELOPMENT_VERSION: Message = Message::new("%1$s, development version of %2$s");

/// The name of `licence`, as GTK's about dialog says it.
#[must_use]
pub const fn licence(licence: Licence) -> Message {
    match licence {
        Licence::Gpl2OrLater => GPL_2,
        Licence::Gpl3OrLater => GPL_3,
        Licence::Lgpl2OrLater => LGPL_2,
        Licence::Lgpl21OrLater => LGPL_2_1,
        Licence::Lgpl3OrLater => LGPL_3,
        Licence::Apache20 => APACHE_2,
    }
}

/// The name of `GPL-2.0-or-later`, as GTK's about dialog says it.
pub const GPL_2: Message = Message::new("GNU General Public License, version 2 or later");

/// The name of `GPL-3.0-or-later`.
pub const GPL_3: Message = Message::new("GNU General Public License, version 3 or later");

/// The name of `LGPL-2.0-or-later`, by its title.
pub const LGPL_2: Message = Message::new("GNU Library General Public License, version 2 or later");

/// The name of `LGPL-2.1-or-later`.
pub const LGPL_2_1: Message =
    Message::new("GNU Lesser General Public License, version 2.1 or later");

/// The name of `LGPL-3.0-or-later`.
pub const LGPL_3: Message = Message::new("GNU Lesser General Public License, version 3 or later");

/// The name of `Apache-2.0`.
pub const APACHE_2: Message = Message::new("Apache License, Version 2.0");

/// The toast where the manual is not installed on the machine (R23.11).
pub const MANUAL_MISSING: Message = Message::new("The manual is not installed");

/// The toast where the manual is installed and could not be opened.
pub const MANUAL_UNOPENED: Message = Message::new("The manual could not be opened");

/// The operations indicator's name and tooltip (R23.5).
pub const OPERATIONS: Message = Message::new("Operations");

/// The button that cancels one operation.
pub const CANCEL: Label = Label::new("Cancel");

/// What an operation that did what it was for says it ended as.
pub const FINISHED: Message = Message::new("Finished");

/// What an operation the person cancelled says it ended as.
pub const CANCELLED: Message = Message::new("Cancelled");

/// The notification of the work that ended while no window of the app
/// was open.
pub const OPERATIONS_ENDED: Message =
    Message::counted("%d operation has ended", "%d operations have ended");

/// Why the session should not end nor the machine sleep while work that
/// writes runs: what the session lists, and what the end of the session asks
/// with.
pub const OPERATIONS_RUNNING: Message = Message::new("Operations are running");

/// The heading of the question closing an app's last window asks while
/// work that writes runs (R23.5).
pub const CLOSING_HEADING: Message =
    Message::counted("Operation Still Running", "Operations Still Running");

/// What the question says of the work that runs.
pub const CLOSING_BODY: Message = Message::counted(
    "It can keep running after the window closes, and a notification tells when it has ended.",
    "They can keep running after the window closes, and a notification tells when they have ended.",
);

/// The question's answer that lets the work run on.
pub const KEEP_RUNNING: Label = Label::new("_Keep Running");

/// The question's answer that cancels the work, and closes.
pub const CANCEL_OPERATIONS: Label = Label::counted("_Cancel Operation", "_Cancel Operations");

/// The question's answer that leaves the window open.
pub const BACK: Label = Label::new("_Back");

/// A search's name: the path bar's toggle and entry (R23.4), the Text
/// Editor's search bar's entry -- one message, so that every app names it
/// alike.
pub const SEARCH: Message = Message::new("Search");

/// The path bar's location, and its entry where a location is typed.
pub const LOCATION: Message = Message::new("Location");

/// The view options' button (R23.4).
pub const VIEW_OPTIONS: Message = Message::new("View Options");

/// The command search (R7.5): its row among the rows every app has
/// (`shortcuts::common`), its entry's placeholder and its accessible name
/// -- one label, a command's.
pub const COMMANDS: Label = Label::new("Search Commands");

/// What a search says where nothing typed finds anything: the command
/// search's, Files', the Text Editor's open popover's -- one message, so
/// that every app says it alike.
pub const NO_RESULTS: Message = Message::new("No Results Found");

/// Every message the kit shows, each looked up in the app's own domain: an
/// app's template lists them beside its own, so that every catalogue
/// translates them (the desktop's rulebook, R9.4). A message added here is
/// new in every app at once: the same change translates it in every
/// language of the desktop's, or each app whose catalogues do not lists it
/// in its `po/untranslated.tsv` until the next release; else that app's
/// translations test fails (R9.5).
pub const MESSAGES: [Message; 44] = [
    Message::new(SHORTCUTS),
    Message::new(TRANSLATOR_CREDITS),
    OPTION_VERSION,
    SECTION_GENERAL,
    SHORTCUT_SHORTCUTS.message(),
    SHORTCUT_HELP.message(),
    SHORTCUT_MAIN_MENU.message(),
    SHORTCUT_PREFERENCES.message(),
    SHORTCUT_CLOSE_WINDOW.message(),
    SHORTCUT_CLOSE_TAB.message(),
    SHORTCUT_QUIT.message(),
    MENU_PREFERENCES.message(),
    MENU_SHORTCUTS.message(),
    MENU_HELP.message(),
    PART_OF,
    NO_WARRANTY,
    UPSTREAM_LICENCE,
    LIBRARY_LICENCE,
    AUTHORS_OF,
    DEVELOPMENT_VERSION,
    GPL_2,
    GPL_3,
    LGPL_2,
    LGPL_2_1,
    LGPL_3,
    APACHE_2,
    MANUAL_MISSING,
    MANUAL_UNOPENED,
    OPERATIONS,
    CANCEL.message(),
    FINISHED,
    CANCELLED,
    OPERATIONS_ENDED,
    OPERATIONS_RUNNING,
    CLOSING_HEADING,
    CLOSING_BODY,
    KEEP_RUNNING.message(),
    CANCEL_OPERATIONS.message(),
    BACK.message(),
    SEARCH,
    LOCATION,
    VIEW_OPTIONS,
    COMMANDS.message(),
    NO_RESULTS,
];

/// The kit's messages that are commands' labels (R23.6): the names of the
/// shortcuts every app has, its menu's entries, its operations' Cancel and
/// its closing question's responses.
/// An app's template marks them, so that a catalogue's translation of one
/// that ends in an ellipsis is found and blessing drops it.
pub const LABELS: [Label; 15] = [
    SHORTCUT_QUIT,
    SHORTCUT_CLOSE_WINDOW,
    SHORTCUT_CLOSE_TAB,
    SHORTCUT_SHORTCUTS,
    COMMANDS,
    SHORTCUT_HELP,
    SHORTCUT_PREFERENCES,
    SHORTCUT_MAIN_MENU,
    MENU_PREFERENCES,
    MENU_SHORTCUTS,
    MENU_HELP,
    CANCEL,
    KEEP_RUNNING,
    CANCEL_OPERATIONS,
    BACK,
];

/// What the kit tells a translator of `message`, where its placeholders
/// need saying: the comment a template gives it (R9.2).
#[must_use]
pub fn note(message: &Message) -> Option<&'static str> {
    match *message {
        NO_WARRANTY => Some(
            "Translators: %1$s is where the licence's text is on the machine, a link to keep as it is; %2$s is the licence's name",
        ),
        UPSTREAM_LICENCE => Some(
            "Translators: %1$s and %4$s are where the licences' texts are on the machine, links to keep as they are; %2$s is the original's licence; %3$s is the year the atomos Desktop changed it; %5$s is the licence of the changed version",
        ),
        LIBRARY_LICENCE => Some(
            "Translators: %s is where the library's copyright file is on the machine, a link to keep as it is",
        ),
        OPERATIONS_ENDED => {
            Some("Translators: %d is how many operations ended while no window of the app was open")
        }
        AUTHORS_OF => Some(
            "Translators: %s is the name of the project the app is based on, such as GNOME Calculator",
        ),
        DEVELOPMENT_VERSION => Some(
            "Translators: %1$s is the name of the project the app is based on, such as GNOME Weather; %2$s is the day the app's code follows the project's development at, as 2026-12-03",
        ),
        _ => None,
    }
}

/// Why an app's translations could not be bound: the cause names the
/// domain and the directory.
#[derive(Debug, thiserror::Error)]
#[error("the app's translations could not be bound")]
pub struct Error {
    /// Why the C library could not be told.
    #[source]
    pub source: atomos_textdomain::Error,
}

/// Binds `domain` to `directory` -- the directory the C library finds
/// `<language>/LC_MESSAGES/<domain>.mo` under -- and its messages to UTF-8,
/// whatever the locale's charset; and beside it the domain of atomos's one
/// writer of quantities, `atomos-quantity-notation`, whose catalogues are
/// laid in the same directory (CONTRIBUTING §5d rule 55). An app calls it
/// once, before its window is made; a test, with the directory it compiled
/// the app's catalogues into.
///
/// # Errors
///
/// [`Error`] where the domain is empty, either holds a zero byte, or the C
/// library refuses the binding for want of memory.
pub fn bind(domain: &str, directory: &Path) -> Result<(), Error> {
    for bound in [domain, atomos_quantity_notation::DOMAIN] {
        atomos_textdomain::bind(bound, directory).map_err(|source| Error { source })?;
    }
    Ok(())
}

/// Binds `domain` to `directory`, as [`bind`] does; where the binding is
/// refused, the journal says so at warning, and the messages stay English.
/// What every program of the desktop binds its messages by
/// (`Program::translate_from`, the greeter's, the shell's and the polkit
/// agent's).
pub fn bind_or_warn(domain: &str, directory: &Path) {
    if let Err(error) = bind(domain, directory) {
        atomos_journal::say(
            atomos_journal::Priority::Warning,
            &APP_TRANSLATIONS_NOT_BOUND,
            atomos_error::said(&error),
        );
    }
}

/// `message` in the language of the locale, from `domain`; the message
/// itself where it is not translated.
#[must_use]
pub fn text(domain: &str, message: &str) -> String {
    glib::dgettext(Some(domain), message).into()
}

/// The form of `singular`/`plural` the language uses for `count`.
#[must_use]
pub fn plural(domain: &str, singular: &str, plural: &str, count: u64) -> String {
    let count = std::ffi::c_ulong::try_from(count).unwrap_or(std::ffi::c_ulong::MAX);
    glib::dngettext(Some(domain), singular, plural, count).into()
}

/// `message` in `context`, which tells two uses of one text apart (`msgctxt`).
#[must_use]
pub fn in_context(domain: &str, context: &str, message: &str) -> String {
    glib::dpgettext2(Some(domain), context, message).into()
}

/// `message` in the language of the locale, from `domain`, by its context
/// where it has one: the singular form of a plural message. The message
/// itself where it is not translated.
#[must_use]
pub fn message(domain: &str, message: &Message) -> String {
    match (message.context, message.plural) {
        (_, Some(_)) => counted(domain, message, 1),
        (Some(context), None) => in_context(domain, context, message.identifier),
        (None, None) => text(domain, message.identifier),
    }
}

/// `message` in the form the language uses for `count`, by its context
/// where it has one; the English form `ngettext` chooses where it is not
/// translated, and where the catalogue's plural rule does not read -- the
/// journal says that once for the catalogue, at warning. A message
/// without a plural is translated whatever the count.
#[must_use]
pub fn counted(domain: &str, message: &Message, count: u64) -> String {
    let Some(plural_form) = message.plural else {
        return self::message(domain, message);
    };
    // The header is the translation of the empty message; the empty
    // message itself where the language has no catalogue of the domain.
    let header = text(domain, "");
    if let Err(error) = plural_rule_of(&header) {
        said_once(domain, header, &error);
        return message.english(Some(count)).to_owned();
    }
    // GLib has no lookup of a plural in a context: the key is what
    // `npgettext` looks up -- the context, EOT and the identifier -- and a
    // key that comes back untranslated is the English form.
    let key = message.context.map_or_else(
        || message.identifier.to_owned(),
        |context| format!("{context}\u{4}{}", message.identifier),
    );
    let looked_up = plural(domain, &key, plural_form, count);
    if looked_up == key {
        message.english(Some(count)).to_owned()
    } else {
        looked_up
    }
}

/// The catalogues whose plural rule did not read, each by its domain and
/// its header, which the journal said once.
static UNREADABLE: Mutex<BTreeSet<(String, String)>> = Mutex::new(BTreeSet::new());

/// Whether the plural rule of the catalogue whose header is `header` reads,
/// as the C library reads it; a header without one, or no header, leaves
/// the C library its own.
///
/// # Errors
///
/// [`plural::Error`] where the header's `Plural-Forms` does not read.
fn plural_rule_of(header: &str) -> Result<(), plural::Error> {
    header
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name.trim() == "Plural-Forms").then(|| value.trim())
        })
        .map_or(Ok(()), |field| plural::Rule::read(field).map(drop))
}

/// Says to the journal, at warning, that the plural rule of `domain`'s
/// catalogue whose header is `header` does not read: the first time it is
/// found, as a program says its counted messages many times.
fn said_once(domain: &str, header: String, error: &plural::Error) {
    if first(&UNREADABLE, domain, header) {
        atomos_journal::say(
            atomos_journal::Priority::Warning,
            &APP_TRANSLATIONS_NOT_BOUND,
            atomos_journal::failure(
                format!(
                    "the plural rule of the catalogue of {domain} does not read, and its counted messages are said in English"
                ),
                error,
            ),
        );
    }
}

/// Whether the catalogue of `domain` whose header is `header` is new to
/// `said`, which keeps it from now on.
fn first(said: &Mutex<BTreeSet<(String, String)>>, domain: &str, header: String) -> bool {
    said.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert((domain.to_owned(), header))
}

/// A text domain as a [`Translation`]: its messages looked up in the C
/// library's catalogue of the domain it names, by [`message`] and
/// [`counted`] -- what a library's writer takes to speak in the person's
/// language, as `atomos-quantity-notation`'s [`crate::numbers::notation`]
/// does with that crate's domain (coretech-r10, ruling E-1: one adapter,
/// the domain its parameter).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Domain(pub &'static str);

impl Translation for Domain {
    fn text(&self, message: &Message) -> String {
        self::message(self.0, message)
    }

    fn counted(&self, message: &Message, count: u64) -> String {
        counted(self.0, message, count)
    }
}

/// `message` in the language of the locale, from the domain of the app
/// `widget` is shown in (`program::of`): what a widget of the kit says,
/// in the app's words. The message's English where the widget is in no
/// app of the kit's yet -- a widget not yet in a window -- which a widget
/// says again once it is (its `root`).
#[must_use]
pub fn in_app_of(widget: &impl IsA<gtk::Widget>, message: &Message) -> String {
    crate::program::of(widget).map_or_else(
        || message.english(None).to_owned(),
        |program| self::message(program.domain, message),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    use atomos_gettext::plural;

    use super::{LABELS, MESSAGES, first, plural_rule_of};

    #[test]
    fn every_label_of_the_kit_is_one_of_its_messages() {
        for label in LABELS {
            assert!(MESSAGES.contains(&label.message()), "{label:?}");
        }
    }

    /// Verifies: R9.5. Technique: equivalence partitioning -- no header,
    /// a header without a rule, one whose rule reads and one whose rule
    /// does not. Oracle: glibc's plural-exp.c, which reads the field.
    #[test]
    fn a_catalogue_s_plural_rule_is_read_from_its_header() {
        assert_eq!(plural_rule_of(""), Ok(()));
        assert_eq!(
            plural_rule_of("Content-Type: text/plain; charset=UTF-8\n"),
            Ok(())
        );
        assert_eq!(
            plural_rule_of(
                "Language: ru\nPlural-Forms: nplurals=3; plural=(n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2);\n"
            ),
            Ok(())
        );
        assert_eq!(
            plural_rule_of("Language: de\nPlural-Forms: nplurals=2; plural=n x;\n"),
            Err(plural::Error::Syntax { at: 2 })
        );
    }

    #[test]
    fn an_unreadable_rule_is_found_new_once_for_each_catalogue() {
        let said = Mutex::new(BTreeSet::new());
        assert!(first(&said, "atomos-files", "Language: de".to_owned()));
        assert!(!first(&said, "atomos-files", "Language: de".to_owned()));
        assert!(first(&said, "atomos-files", "Language: fr".to_owned()));
        assert!(first(&said, "atomos-weather", "Language: de".to_owned()));
    }
}
