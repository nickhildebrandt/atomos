// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-save-changes-dialog.c`; ported to Rust, a draft
//! saved under a name no file holds and a failed save stopping the closing.
//!
//! The question before documents with unsaved changes are closed: an alert
//! listing them, each with a check that it is saved, and Cancel, Discard
//! and Save (GNOME Text Editor's `src/editor-save-changes-dialog.c`).
//!
//! [`ask`] returns the person's answer; the window saves, discards or keeps
//! the documents. A document saved here goes to its [`target`]: its own
//! file, or for a draft a file of the person's Documents folder under the
//! name its first words suggest, without a further question, as upstream
//! does (#28, kept), and of the home folder where no Documents folder is
//! configured (upstream passed none on and crashed, #29). Upstream wrote
//! over a file of that name already there; the target is a name no file
//! holds, reserved by making the file empty where none is, which the save
//! then replaces (#113). A save that fails stops the closing, and the
//! document stays open with its draft; upstream logged it and closed
//! anyway, losing the changes (#30).

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::label;
use atomos_gettext::Message;
use atomos_text_editor_model::path;

use crate::document::Document;
use crate::messages::{self, filled, translated};

/// The alert's body.
pub const OPEN_DOCUMENTS_UNSAVED: Message = Message::new(
    "Open documents contain unsaved changes. Changes which are not saved will be permanently lost.",
);

/// The response that keeps the documents open.
const CANCEL: &str = "cancel";

/// The response that closes the documents, their changes lost.
const DISCARD: &str = "discard";

/// The response that saves the documents checked.
const SAVE: &str = "save";

/// What the person answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Save these documents, the ones left checked, and close. The
    /// documents not listed were unchecked: they are closed unsaved.
    Save(Vec<Document>),
    /// Close every document, its changes lost.
    Discard,
    /// Keep every document open.
    Cancel,
}

/// Asks whether `documents`, which have unsaved changes, are saved before
/// they are closed, in an alert over `parent`, shown once the answer is
/// awaited. The answer holds `parent` only until the alert is shown, and
/// nothing borrowed: a window closed while the person thinks goes. What
/// the checks say is taken as the person answers, before the alert closes
/// and lets them go; a check gone by then counts as checked, as it was
/// shown: no document is dropped unasked.
pub fn ask<P: IsA<gtk::Widget>>(
    parent: &P,
    documents: &[Document],
) -> impl Future<Output = Answer> + use<P> {
    let asked = (!documents.is_empty()).then(|| alert(parent, documents));
    async move {
        let Some((chosen, checked)) = asked else {
            return Answer::Discard;
        };
        match chosen.await.as_str() {
            SAVE => Answer::Save(checked.take()),
            DISCARD => Answer::Discard,
            _ => Answer::Cancel,
        }
    }
}

/// The response of the person, once given.
type Response = std::pin::Pin<Box<dyn Future<Output = glib::GString>>>;

/// The alert of [`ask`] over `parent`, and the documents left checked,
/// taken as the person answers Save.
fn alert(
    parent: &impl IsA<gtk::Widget>,
    documents: &[Document],
) -> (Response, Rc<RefCell<Vec<Document>>>) {
    let dialog = adw::AlertDialog::new(
        Some(&translated(messages::SAVE_CHANGES)),
        Some(&translated(OPEN_DOCUMENTS_UNSAVED)),
    );
    let discard = if documents.len() == 1 {
        messages::DISCARD
    } else {
        messages::DISCARD_ALL
    };
    label::add_responses(
        &dialog,
        &[
            (CANCEL, messages::CANCEL),
            (DISCARD, discard),
            (SAVE, messages::SAVE),
        ],
        translated,
    );
    dialog.set_response_appearance(DISCARD, adw::ResponseAppearance::Destructive);
    dialog.set_response_appearance(SAVE, adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some(SAVE));
    dialog.set_close_response(CANCEL);
    dialog.set_prefer_wide_layout(true);
    let group = adw::PreferencesGroup::new();
    // The checks belong to the alert; the handler holds them weakly, so
    // that rows it lets go are not kept for it (R12.3).
    let checks: Vec<(Document, glib::WeakRef<gtk::CheckButton>)> = documents
        .iter()
        .map(|document| (document.clone(), row(&group, document).downgrade()))
        .collect();
    dialog.set_extra_child(Some(&group));
    let checked = Rc::new(RefCell::new(Vec::new()));
    let taken = Rc::clone(&checked);
    // Runs before any handler connected later, and before the alert
    // closes and frees its rows.
    dialog.connect_response(Some(SAVE), move |_, _| {
        taken.replace(
            checks
                .iter()
                .filter(|(_, check)| check.upgrade().is_none_or(|check| check.is_active()))
                .map(|(document, _)| document.clone())
                .collect(),
        );
    });
    (dialog.choose_future(Some(parent)), checked)
}

/// Adds `document`'s row to `group`: its title, the folder it is saved
/// in -- and, for a remnant, that it was read only in part and its file is
/// gone ([`Document::remnant`]) -- and the check that it is saved,
/// checked. Returns the check.
fn row(group: &adw::PreferencesGroup, document: &Document) -> gtk::CheckButton {
    let check = gtk::CheckButton::builder()
        .active(true)
        .valign(gtk::Align::Center)
        .build();
    let row = adw::ActionRow::new();
    row.set_use_markup(false);
    row.set_title(&title(document));
    row.set_subtitle(&subtitle(document));
    row.add_prefix(&check);
    row.set_activatable_widget(Some(&check));
    // The check is named by its row's title, which says what it saves.
    check.update_relation(&[gtk::accessible::Relation::LabelledBy(&[row.upcast_ref()])]);
    group.add(&row);
    check
}

/// The title a document is listed by: a draft's marked new.
#[must_use]
pub fn title(document: &Document) -> String {
    let title = document.title();
    if document.file().is_some() {
        title
    } else {
        filled(messages::NEW_FILE, &[&title])
    }
}

/// What a document's row says below its title: the folder it is saved in,
/// and for a remnant, on a line of its own, that it is one.
fn subtitle(document: &Document) -> String {
    let folder = folder(document);
    if document.remnant() {
        format!("{folder}\n{}", translated(messages::REMNANT_UNSAVED))
    } else {
        folder
    }
}

/// The folder a document is saved in, written short.
fn folder(document: &Document) -> String {
    let directory = document.file().map_or_else(
        || Some(gio::File::for_path(documents_folder())),
        |file| file.parent(),
    );
    match directory {
        None => "/".to_owned(),
        Some(directory) => match directory.path() {
            Some(local) if directory.is_native() => path::collapse(
                &local.to_string_lossy(),
                &glib::home_dir().to_string_lossy(),
            ),
            _ => directory.uri().to_string(),
        },
    }
}

/// The person's Documents folder, or the home folder where none is
/// configured.
#[must_use]
pub fn documents_folder() -> PathBuf {
    glib::user_special_dir(glib::UserDirectory::Documents).unwrap_or_else(glib::home_dir)
}

/// How many names a draft's file is tried under in the Documents folder,
/// `name.txt` to `name (100).txt`, before saving it there fails.
const FREE_NAME_TRIES: u32 = 100;

/// A name of the Documents folder reserved for a draft: an empty file made
/// there, which the draft's save then replaces. Let go without the draft
/// having become its file -- the save failed, or never came -- the empty
/// file goes again, without blocking: [`Self::release`] waits for it, a
/// reservation dropped unreleased lets it go in the background. Only the
/// file made goes: one of its name another program made in its place
/// meanwhile, empty too, has another entity tag, and stays. It reads as the
/// file it reserves.
#[derive(Debug)]
pub struct Reservation {
    /// The file reserved.
    file: gio::File,
    /// The draft it is reserved for.
    draft: Document,
    /// The entity tag of the empty file made, as GIO gave it once it was
    /// closed.
    etag: Option<glib::GString>,
    /// Whether it was released, its file let go already.
    released: bool,
}

impl std::ops::Deref for Reservation {
    type Target = gio::File;

    fn deref(&self) -> &gio::File {
        &self.file
    }
}

impl Reservation {
    /// Lets the reservation go after the save, and waits until its file,
    /// where the draft did not become it and it is still empty, is gone.
    pub async fn release(mut self) {
        self.released = true;
        unreserved(&self.file, &self.draft, self.etag.as_deref()).await;
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        let (file, draft, etag) = (self.file.clone(), self.draft.clone(), self.etag.take());
        glib::spawn_future_local(async move { unreserved(&file, &draft, etag.as_deref()).await });
    }
}

/// Deletes `file`, reserved for `draft`, unless the draft became it; only
/// while it is the empty file made for it, of the entity tag `etag`: one a
/// save wrote to some other way, through the administrator's address,
/// holds the text, and one another program made in its place is not ours
/// (where GIO gave no tag, the name and the emptiness decide).
/// Asked of GIO, without blocking (R12.4).
async fn unreserved(file: &gio::File, draft: &Document, etag: Option<&str>) {
    if draft.file().is_some_and(|saved| saved.equal(file)) {
        return;
    }
    let empty = file
        .query_info_future(
            "standard::type,standard::size,etag::value",
            gio::FileQueryInfoFlags::NOFOLLOW_SYMLINKS,
            glib::Priority::DEFAULT,
        )
        .await
        .is_ok_and(|info| {
            info.file_type() == gio::FileType::Regular
                && info.attribute_uint64(gio::FILE_ATTRIBUTE_STANDARD_SIZE) == 0
                && etag.is_none_or(|etag| info.etag().as_deref() == Some(etag))
        });
    if empty {
        let _ = file.delete_future(glib::Priority::DEFAULT).await;
    }
}

/// The file a draft is saved to, reserved: a file of the Documents folder
/// named after its first words that no file held, made empty there and
/// then -- `name.txt`, else `name (2).txt`, `name (3).txt` and on. A name a
/// file takes while it is tried is passed over, since the file is made only
/// where none is: the save replaces nothing but the file reserved.
///
/// # Errors
///
/// Where a name cannot be made, or every name tried is taken.
pub async fn target(draft: &Document) -> Result<Reservation, glib::Error> {
    let folder = documents_folder();
    let name = draft.suggested_name();
    for number in 1..=FREE_NAME_TRIES {
        let file = gio::File::for_path(folder.join(numbered(&name, number)));
        match file
            .create_future(gio::FileCreateFlags::NONE, glib::Priority::DEFAULT)
            .await
        {
            Ok(stream) => {
                let mut reserved = Reservation {
                    file,
                    draft: draft.clone(),
                    etag: None,
                    released: false,
                };
                stream.close_future(glib::Priority::DEFAULT).await?;
                reserved.etag = stream.etag();
                return Ok(reserved);
            }
            Err(error) if error.matches(gio::IOErrorEnum::Exists) => {}
            Err(error) => return Err(error),
        }
    }
    Err(glib::Error::new(
        gio::IOErrorEnum::Exists,
        &format!("every name for {name:?} in {} is taken", folder.display()),
    ))
}

/// The `number`th name tried for a file called `name`: `name` itself,
/// then the number in brackets before its suffix -- `name (2).txt` -- or at
/// its end where it has none, a leading dot starting no suffix.
#[must_use]
fn numbered(name: &str, number: u32) -> String {
    if number == 1 {
        return name.to_owned();
    }
    let (stem, suffix) = match name.rfind('.') {
        Some(dot) if dot > 0 => name.split_at(dot),
        _ => (name, ""),
    };
    format!("{stem} ({number}){suffix}")
}

/// The messages the alert adds to the common ones.
#[must_use]
pub(crate) fn messages() -> Vec<Message> {
    vec![OPEN_DOCUMENTS_UNSAVED]
}

#[cfg(test)]
mod tests {
    use super::{OPEN_DOCUMENTS_UNSAVED, messages, numbered};

    #[test]
    fn the_alert_adds_upstreams_body() {
        assert_eq!(messages(), vec![OPEN_DOCUMENTS_UNSAVED]);
        assert!(
            OPEN_DOCUMENTS_UNSAVED
                .identifier
                .starts_with("Open documents contain")
        );
    }

    /// A free name is numbered before its suffix; a name without one, or
    /// with a leading dot alone, is numbered at its end.
    #[test]
    fn a_free_name_is_numbered_before_its_suffix() {
        assert_eq!(numbered("Notes.txt", 1), "Notes.txt");
        assert_eq!(numbered("Notes.txt", 2), "Notes (2).txt");
        assert_eq!(numbered("archive.tar.gz", 3), "archive.tar (3).gz");
        assert_eq!(numbered("README", 2), "README (2)");
        assert_eq!(numbered(".profile", 4), ".profile (4)");
    }
}
