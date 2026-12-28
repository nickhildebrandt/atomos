// SPDX-License-Identifier: Apache-2.0

//! A command's label: what a button, a menu's entry -- the primary menu's,
//! a secondary menu's, a context menu's --, a dialog's response and a
//! shortcut's name say. One rule for every app, the shell and every
//! language (the owner, 2026-12-22; the desktop's rulebook, R23.6): a
//! label is written in title case with its mnemonic and never ends in an
//! ellipsis, also where the command opens a dialog first. A command that
//! does something that cannot be undone asks first whatever its label
//! says (R23.8), so the label carries no promise of a question.
//!
//! A [`Label`] in code is a message in title case that cannot end in an
//! ellipsis: its constructors are `const fn`s that refuse an English
//! original in sentence case or with an ellipsis
//! (`atomos_desktop_vocabulary::case`), so a label constant that breaks the
//! rule is a program that does not compile. The common acts' labels are
//! made of the desktop's one vocabulary (`atomos_desktop_vocabulary::acts`)
//! by [`Label::name_of`] and [`Label::command_of`], never worded again. Code sets a command's
//! label through this module alone -- [`add_responses`],
//! [`set_response_label`], [`set_button`], [`set_text`],
//! [`set_accept_label`], [`set_toast_button`], [`set_banner_button`] (and
//! [`remove_banner_button`], which sets none), [`append_entry`],
//! [`insert_entry`], [`append_submenu`] -- each taking a [`Label`]: GTK's,
//! libadwaita's and GIO's own ways to set one from a string are refused
//! everywhere else by Clippy (`ci/owners.tsv`), and an app lists its labels
//! for its translations (`messages::LABELS`), whose catalogues the test kit
//! holds to the rule in every language. A label read at run time -- an
//! entry of a menu an interface definition declares, a translation -- is
//! held to the ellipsis rule by [`Label::admits`]: the desktop's test kit
//! holds every app's menus, buttons and catalogues to it. What keeps an
//! ellipsis is text cut off where it does not fit, and running text: a
//! status such as "Loading…", a hint, a sentence.
//!
//! ```
//! use atomos_desktop_kit::label::Label;
//!
//! const EXPORT: Label = Label::new("_Export Laps");
//! assert_eq!(EXPORT.message().identifier, "_Export Laps");
//! ```
//!
//! ```compile_fail
//! use atomos_desktop_kit::label::Label;
//!
//! // Refused when the program is compiled: a label ends in no ellipsis.
//! const EXPORT: Label = Label::new("_Export Laps\u{2026}");
//! ```
//!
//! ```
//! use atomos_desktop_kit::label::Label;
//!
//! // Its twin, which compiles: the same label in title case.
//! const EXPORT: Label = Label::new("_Export Laps");
//! ```
//!
//! ```compile_fail
//! use atomos_desktop_kit::label::Label;
//!
//! // Refused when the program is compiled: a label is in title case.
//! const EXPORT: Label = Label::new("_Export laps");
//! ```

use adw::prelude::*;
use atomos_desktop_vocabulary::acts::Act;
use atomos_desktop_vocabulary::case::is_title_case;
use atomos_gettext::{Message, ends_in_ellipsis};

/// What a refused label's constructor says, when the program is compiled.
const REFUSED: &str = "a command's label is written in title case and never ends in an ellipsis (the desktop's rulebook, R23.6)";

/// A command's label: a message whose identifier, and plural where it has
/// one, is in title case and ends in no ellipsis; [`Label::message`] is the
/// message, to be translated as every message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Label(Message);

impl Label {
    /// A label without context or plural form.
    ///
    /// # Panics
    ///
    /// Where `identifier` is not in title case or ends in an ellipsis: in a
    /// constant, when the program is compiled.
    #[must_use]
    pub const fn new(identifier: &'static str) -> Self {
        Self::of(Message::new(identifier))
    }

    /// A label with a context.
    ///
    /// # Panics
    ///
    /// As [`Label::new`].
    #[must_use]
    pub const fn in_context(context: &'static str, identifier: &'static str) -> Self {
        Self::of(Message::in_context(context, identifier))
    }

    /// A label whose form depends on a count (`ngettext`).
    ///
    /// # Panics
    ///
    /// Where either form is not in title case or ends in an ellipsis: in a
    /// constant, when the program is compiled.
    #[must_use]
    pub const fn counted(singular: &'static str, plural: &'static str) -> Self {
        Self::of(Message::counted(singular, plural))
    }

    /// The message the label is.
    #[must_use]
    pub const fn message(self) -> Message {
        self.0
    }

    /// Whether `text`, a label read at run time -- an entry of a menu, a
    /// button's text, a translation --, is one a [`Label`] could be: it
    /// ends in no ellipsis, in any form a translator writes one.
    #[must_use]
    pub const fn admits(text: &str) -> bool {
        !ends_in_ellipsis(text)
    }

    /// `message` as a label: a message of a crate that does not depend on
    /// the kit, a model's, made a label in a constant of the app's.
    ///
    /// ```compile_fail
    /// use atomos_desktop_kit::label::Label;
    /// use atomos_gettext::Message;
    ///
    /// // A model's words, refused as a label when the program is compiled.
    /// const POWER_OFF: Label = Label::of(Message::new("Power Off\u{2026}"));
    /// ```
    ///
    /// # Panics
    ///
    /// Where its identifier or its plural is not in title case or ends in
    /// an ellipsis: in a constant, when the program is compiled.
    #[must_use]
    pub const fn of(message: Message) -> Self {
        let plural = match message.plural {
            Some(plural) => plural,
            None => "",
        };
        assert!(
            Self::admits(message.identifier)
                && Self::admits(plural)
                && is_title_case(message.identifier)
                && is_title_case(plural),
            "{}",
            REFUSED
        );
        Self(message)
    }

    /// The name of the common act `act`: what a shortcuts dialog lists it
    /// as, and a button's tooltip that does it.
    #[must_use]
    pub const fn name_of(act: Act) -> Self {
        Self::of(act.name)
    }

    /// The command of the common act `act`: its name with its mnemonic, as
    /// a menu's entry says it.
    #[must_use]
    pub const fn command_of(act: Act) -> Self {
        Self::of(act.command)
    }
}

/// Adds `responses` to `dialog`, each its identifier and its label, shown
/// as `translate` translates its message: an app's own translation
/// (`messages::translated`) or the kit's ([`crate::translation::message`]
/// in its domain).
pub fn add_responses(
    dialog: &impl IsA<adw::AlertDialog>,
    responses: &[(&str, Label)],
    translate: impl Fn(Message) -> String,
) {
    let shown: Vec<(&str, String)> = responses
        .iter()
        .map(|(response, label)| (*response, translate(label.message())))
        .collect();
    let responses: Vec<(&str, &str)> = shown
        .iter()
        .map(|(response, text)| (*response, text.as_str()))
        .collect();
    #[expect(
        clippy::disallowed_methods,
        reason = "the kit's one way to label a dialog's responses, from Labels (R23.6)"
    )]
    dialog.add_responses(&responses);
}

/// Gives `dialog`'s response `response` the label `label`, translated by
/// `translate` as [`add_responses`] translates one.
pub fn set_response_label(
    dialog: &impl IsA<adw::AlertDialog>,
    response: &str,
    label: Label,
    translate: impl FnOnce(Message) -> String,
) {
    #[expect(
        clippy::disallowed_methods,
        reason = "the kit's one way to label a dialog's response, from a Label (R23.6)"
    )]
    dialog.set_response_label(response, &translate(label.message()));
}

/// Gives `button` the label `label`, translated by `translate` as
/// [`add_responses`] translates one.
pub fn set_button(
    button: &impl IsA<gtk::Button>,
    label: Label,
    translate: impl FnOnce(Message) -> String,
) {
    #[expect(
        clippy::disallowed_methods,
        reason = "the kit's one way to label a button, from a Label (R23.6)"
    )]
    button.set_label(&translate(label.message()));
}

/// Gives `text`, the label a button holds as its child -- a menu's entry
/// drawn as a button, aligned at its start -- the label `label`, its
/// mnemonic marked, translated by `translate` as [`add_responses`]
/// translates one.
pub fn set_text(text: &gtk::Label, label: Label, translate: impl FnOnce(Message) -> String) {
    text.set_text_with_mnemonic(&translate(label.message()));
}

/// Gives `dialog`'s button that accepts a choice the label `label`,
/// translated by `translate` as [`add_responses`] translates one.
pub fn set_accept_label(
    dialog: &gtk::FileDialog,
    label: Label,
    translate: impl FnOnce(Message) -> String,
) {
    #[expect(
        clippy::disallowed_methods,
        reason = "the kit's one way to label a file dialog's accepting button, from a Label (R23.6)"
    )]
    dialog.set_accept_label(Some(&translate(label.message())));
}

/// Gives `toast` a button labelled `label`, translated by `translate` as
/// [`add_responses`] translates one; the toast's action is its own.
pub fn set_toast_button(
    toast: &adw::Toast,
    label: Label,
    translate: impl FnOnce(Message) -> String,
) {
    #[expect(
        clippy::disallowed_methods,
        reason = "the kit's one way to label a toast's button, from a Label (R23.6)"
    )]
    toast.set_button_label(Some(&translate(label.message())));
}

/// Gives `banner` a button labelled `label`, translated by `translate` as
/// [`add_responses`] translates one.
pub fn set_banner_button(
    banner: &adw::Banner,
    label: Label,
    translate: impl FnOnce(Message) -> String,
) {
    #[expect(
        clippy::disallowed_methods,
        reason = "the kit's one way to label a banner's button, from a Label (R23.6)"
    )]
    banner.set_button_label(Some(&translate(label.message())));
}

/// Takes the button off `banner`, which then says a state no act of the
/// person's on it ends: libadwaita shows no button for no label, and
/// reads it back as an empty one.
pub fn remove_banner_button(banner: &adw::Banner) {
    #[expect(
        clippy::disallowed_methods,
        reason = "the kit's one way to take a banner's button away, which sets no label (R23.6)"
    )]
    banner.set_button_label(None);
}

/// Appends to `menu` an entry labelled `label`, translated by `translate`
/// as [`add_responses`] translates one, that activates the detailed action
/// `action`.
pub fn append_entry(
    menu: &gio::Menu,
    label: Label,
    action: &str,
    translate: impl FnOnce(Message) -> String,
) {
    #[expect(
        clippy::disallowed_methods,
        reason = "the kit's one way to add a menu's entry, from a Label (R23.6)"
    )]
    menu.append(Some(&translate(label.message())), Some(action));
}

/// Puts into `menu` at `position` an entry labelled `label`, translated by
/// `translate` as [`add_responses`] translates one, that activates the
/// detailed action `action`: where an entry stands between entries an
/// interface definition declares.
pub fn insert_entry(
    menu: &gio::Menu,
    position: i32,
    label: Label,
    action: &str,
    translate: impl FnOnce(Message) -> String,
) {
    #[expect(
        clippy::disallowed_methods,
        reason = "the kit's one way to put a menu's entry in place, from a Label (R23.6)"
    )]
    menu.insert(position, Some(&translate(label.message())), Some(action));
}

/// Appends to `menu` the submenu `submenu`, its entry labelled `label`,
/// translated by `translate` as [`add_responses`] translates one.
pub fn append_submenu(
    menu: &gio::Menu,
    label: Label,
    submenu: &impl IsA<gio::MenuModel>,
    translate: impl FnOnce(Message) -> String,
) {
    #[expect(
        clippy::disallowed_methods,
        reason = "the kit's one way to add a submenu's entry, from a Label (R23.6)"
    )]
    menu.append_submenu(Some(&translate(label.message())), submenu);
}

#[cfg(test)]
mod tests {
    use atomos_desktop_vocabulary::acts::SAVE_AS;
    use atomos_gettext::Message;
    use proptest::prelude::*;

    use super::Label;

    /// Labels made when the test is compiled, one of each constructor.
    const OPEN: Label = Label::new("_Open");
    const EXTRACT: Label = Label::in_context("Action", "_Extract");
    const DELETE: Label = Label::counted("_Delete %d File", "_Delete %d Files");

    #[test]
    fn a_label_is_the_message_it_was_made_of() {
        assert_eq!(OPEN.message(), Message::new("_Open"));
        assert_eq!(EXTRACT.message(), Message::in_context("Action", "_Extract"));
        assert_eq!(
            DELETE.message(),
            Message::counted("_Delete %d File", "_Delete %d Files")
        );
    }

    #[test]
    fn a_label_read_at_run_time_is_admitted_without_an_ellipsis() {
        for admitted in ["_Open", "Save _As", "Loading\u{2026} done", "Done.", ""] {
            assert!(Label::admits(admitted), "{admitted:?}");
        }
        for refused in [
            "_Open\u{2026}",
            "Save _As...",
            "\u{958b}\u{304f}\u{22ef}(_O)",
            "Wecker hinzu_f\u{fc}gen \u{2026}",
        ] {
            assert!(!Label::admits(refused), "{refused:?}");
        }
    }

    /// A label made at run time by the constructor its parts ask for,
    /// where it can be refused.
    fn made(
        context: Option<&'static str>,
        identifier: &'static str,
        plural: Option<&'static str>,
    ) -> Label {
        match (context, plural) {
            (Some(context), _) => Label::in_context(context, identifier),
            (None, Some(plural)) => Label::counted(identifier, plural),
            (None, None) => Label::new(identifier),
        }
    }

    #[test]
    fn a_common_act_s_labels_are_its_name_and_its_command() {
        assert_eq!(Label::name_of(SAVE_AS).message(), SAVE_AS.name);
        assert_eq!(Label::command_of(SAVE_AS).message(), SAVE_AS.command);
    }

    #[test]
    fn a_label_made_at_run_time_is_the_one_made_when_compiled() {
        assert_eq!(made(None, "_Open", None), OPEN);
        assert_eq!(made(Some("Action"), "_Extract", None), EXTRACT);
        assert_eq!(
            made(None, "_Delete %d File", Some("_Delete %d Files")),
            DELETE
        );
    }

    #[test]
    fn a_label_ending_in_an_ellipsis_or_in_sentence_case_is_refused_with_the_rule() {
        for (context, identifier, plural) in [
            (None, "_Open\u{2026}", None),
            (Some("Action"), "_Extract\u{2026}", None),
            (None, "_Delete %d File", Some("_Delete %d Files\u{2026}")),
            (None, "_Delete %d File...", Some("_Delete %d Files")),
            (None, "Select all", None),
            (Some("Action"), "_Extract here", None),
            (None, "_Delete %d File", Some("_Delete %d files")),
        ] {
            let refused = std::panic::catch_unwind(|| made(context, identifier, plural));
            // The refusal is formatted, so what it says is a `String`.
            let said = refused
                .err()
                .and_then(|payload| payload.downcast_ref::<String>().cloned());
            assert_eq!(
                said.as_deref(),
                Some(super::REFUSED),
                "{identifier:?} {plural:?}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_text_is_admitted_exactly_where_it_ends_in_no_ellipsis(text in "(.|\u{2026}|\\.| |\\(_.\\)){0,16}") {
            prop_assert_eq!(Label::admits(&text), atomos_gettext::without_ellipsis(&text) == text);
        }
    }
}
