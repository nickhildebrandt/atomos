// SPDX-License-Identifier: GPL-3.0-or-later

//! The person's consent to setting a document's changes aside: what
//! [`crate::document::Document::reload`] takes, so that no read of a file
//! again can discard unsaved text unasked (R23.8: a command that cannot be
//! undone asks first). A consent is made only here, four ways:
//!
//! - [`Consent::unchanged`], where the text has nothing to lose -- no
//!   change of the person's, and so no draft -- and
//!   `Consent::while_unchanged`, the same checked as the read begins: a
//!   document's first read;
//! - [`ask`] -- for a read in another encoding, a discard, and Retry --,
//!   the person's answer to an `AdwAlertDialog` that names the
//!   loss, its destructive response theirs to choose and Cancel the
//!   default (GNOME Text Editor's own question before a re-read in another
//!   encoding, commit 9383f5c of 2026-11-13, newer than the 51.0 the port
//!   follows: its heading, then "Unsaved changes will be permanently lost.",
//!   then Cancel and the act; its body here the desktop's one sentence of
//!   what cannot be undone, "This cannot be undone.");
//! - `Consent::pressed`, the person's press of a button whose own label
//!   says that the changes are discarded ("Discard Changes and Reload" of
//!   the bar that says the file changed on disk), its one caller.
//!
//! A consent is the one document's it was given for, and one given because
//! the text had nothing to lose holds only while that stays so: the read
//! refuses it otherwise (`Consent::spend`).

use adw::prelude::*;
use atomos_desktop_kit::label::{self, Label};
use atomos_gettext::Message;

use crate::document::Document;
use crate::messages::{self, translated};

/// The person's consent to setting a document's changes aside, made only
/// by this module's ways and spent by the read it allows.
#[derive(Debug)]
#[must_use = "a consent allows one read, which spends it"]
pub struct Consent {
    /// The document it was given for.
    document: Document,
    /// Whether it was given because the text had nothing to lose, not by
    /// the person.
    unchanged: bool,
}

impl Consent {
    /// A consent where `document` has nothing to lose: no change of the
    /// person's, which is also no draft.
    #[must_use]
    pub fn unchanged(document: &Document) -> Option<Self> {
        (!document.is_modified()).then(|| Self {
            document: document.clone(),
            unchanged: true,
        })
    }

    /// A consent for a read of `document` that holds only while it has no
    /// change of the person's, which the read checks as it begins
    /// (`Consent::spend`): the first read of a document made for its file
    /// or its draft.
    pub(crate) fn while_unchanged(document: &Document) -> Self {
        Self {
            document: document.clone(),
            unchanged: true,
        }
    }

    /// The consent of a press of a button whose label says that the
    /// changes of `document` are discarded.
    pub(crate) fn pressed(document: &Document) -> Self {
        Self {
            document: document.clone(),
            unchanged: false,
        }
    }

    /// Spends the consent on a read of `document`, which it allows where it
    /// was given for `document`, and, given because the text had nothing to
    /// lose, where it still has none.
    ///
    /// # Errors
    ///
    /// One that says the consent does not allow the read.
    pub(crate) fn spend(self, document: &Document) -> Result<(), glib::Error> {
        if self.document != *document {
            Err(glib::Error::new(
                gio::IOErrorEnum::InvalidArgument,
                "the consent was given for another document",
            ))
        } else if self.unchanged && document.is_modified() {
            Err(glib::Error::new(
                gio::IOErrorEnum::InvalidArgument,
                "the document was changed since the consent was given",
            ))
        } else {
            Ok(())
        }
    }
}

/// A question that asks before a document's changes are set aside.
#[derive(Debug, Clone, Copy)]
pub struct Question {
    /// Its heading, filled with the document's title.
    pub heading: Message,
    /// Its body, filled with the document's title.
    pub body: Message,
    /// The act that sets the changes aside, the destructive response.
    pub act: Label,
}

/// The question before a document is read again in an encoding a person
/// chose, which sets its changes aside.
pub const REOPEN: Question = Question {
    heading: messages::REOPEN_HEADING,
    body: messages::CANNOT_BE_UNDONE,
    act: messages::DISCARD_AND_REOPEN,
};

/// The question before a document's changes are discarded.
pub const DISCARD: Question = Question {
    heading: messages::DISCARD_CHANGES_TO,
    body: messages::CANNOT_BE_UNDONE,
    act: messages::DISCARD,
};

/// The consent to setting `document`'s changes aside: at once where it
/// has none, else the person's answer to `question`, asked over `parent`;
/// `None` where they keep their changes.
pub async fn ask(
    parent: &impl IsA<gtk::Widget>,
    document: &Document,
    question: Question,
) -> Option<Consent> {
    if let Some(consent) = Consent::unchanged(document) {
        return Some(consent);
    }
    let title = document.title();
    let dialog = adw::AlertDialog::new(
        Some(&messages::filled(question.heading, &[&title])),
        Some(&messages::filled(question.body, &[&title])),
    );
    label::add_responses(
        &dialog,
        &[("cancel", messages::CANCEL), ("act", question.act)],
        translated,
    );
    dialog.set_response_appearance("act", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    (dialog.choose_future(Some(parent)).await == "act").then(|| Consent::pressed(document))
}
