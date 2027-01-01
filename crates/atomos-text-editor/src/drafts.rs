// SPDX-License-Identifier: GPL-3.0-or-later

//! The documents' drafts in the app's store of unsaved work
//! (`atomos-drafts`, D-20261224-1434-7): each document's draft is one
//! draft of the store, named by the document's draft identifier, whose one
//! part, [`TEXT`], is the text as it would be saved, in UTF-8. The store
//! writes each version whole or not at all and keeps it until the program
//! ends it; the calls here make its work on GIO's pool, off the main
//! thread, and say its errors as the documents' GIO errors.

use std::time::SystemTime;

use atomos_drafts::{Content, DraftName, Ending, Label, Store, Version};
use atomos_journal::Priority;
use atomos_journal::message::text_editor::{
    TEXT_EDITOR_DRAFT_NOT_DELETED, TEXT_EDITOR_DRAFTS_NOT_SWEPT,
};

use crate::document::LARGEST;
use crate::worker::{gio_error, joined};

/// The label of a draft's one part: its text.
pub const TEXT: &str = "text";

/// The store's name of the draft `id`, and the label of its text.
fn named(id: &str) -> Result<(DraftName, Label), atomos_drafts::Unnamed> {
    Ok((id.parse()?, TEXT.parse()?))
}

/// `error`, said whole, as the error of the work on GIO's pool, of the
/// kind of the system's error it holds, so that GIO's code for it is kept
/// (REQ-SEC-250): a draft's folder whose place is a file is GIO's
/// `NOT_DIRECTORY`, not its failure without a kind.
fn failure(error: &(dyn std::error::Error + 'static)) -> std::io::Error {
    let kind = std::iter::successors(Some(error), |cause| cause.source())
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
        .map_or(std::io::ErrorKind::Other, std::io::Error::kind);
    std::io::Error::new(kind, atomos_error::said(error))
}

/// `text` written as the draft `id`'s, whole, in `store`.
///
/// # Errors
///
/// The store's error, the draft as it was before.
pub async fn written(store: Store, id: String, text: Vec<u8>) -> Result<(), glib::Error> {
    let written = gio::spawn_blocking(move || {
        let (draft, label) = named(&id).map_err(|error| failure(&error))?;
        store
            .write(&draft, &Version::new().with(label, Content::New(&text)))
            .map(|_| ())
            .map_err(|error| failure(&error))
    })
    .await;
    joined(written).map_err(gio_error)
}

/// The text the draft `id` holds in `store`, and when it was last changed;
/// none where the store holds no such draft.
///
/// # Errors
///
/// The store's error, or one saying that the draft holds no text.
pub async fn read(store: Store, id: String) -> Result<Option<(Vec<u8>, SystemTime)>, glib::Error> {
    let read = gio::spawn_blocking(move || {
        let (draft, label) = named(&id).map_err(|error| failure(&error))?;
        let Some(kept) = store
            .read(&draft, LARGEST)
            .map_err(|error| failure(&error))?
        else {
            return Ok(None);
        };
        kept.first(&label)
            .map(|text| Some((text.to_vec(), kept.changed)))
            .ok_or_else(|| std::io::Error::other(format!("the draft {draft} holds no {TEXT}")))
    })
    .await;
    joined(read).map_err(gio_error)
}

/// Whether `store` holds the draft `id`; a store that cannot be asked
/// holds it, so that its page is restored and its read says why.
pub async fn held(store: Store, id: String) -> bool {
    let held = gio::spawn_blocking(move || {
        let (draft, _) = named(&id).map_err(|error| failure(&error))?;
        store.holds(&draft).map_err(|error| failure(&error))
    })
    .await;
    joined(held).unwrap_or(true)
}

/// Ends the draft `id` in `store`, as `ending` says; a failure is said to
/// the journal, and the draft is kept.
pub async fn ended(store: Store, id: String, ending: Ending) {
    let ended = gio::spawn_blocking(move || {
        let (draft, _) = named(&id).map_err(|error| failure(&error))?;
        store.end(&draft, ending).map_err(|error| failure(&error))
    })
    .await;
    if let Err(error) = joined(ended) {
        atomos_journal::say(
            Priority::Warning,
            &TEXT_EDITOR_DRAFT_NOT_DELETED,
            format_args!(
                "a draft could not be ended: {}",
                atomos_desktop_kit::journal::said(&error)
            ),
        );
    }
}

/// The names of the drafts `store` holds, after what no draft is was
/// swept away (the store's one rule of retention), each with when it was
/// last changed; none where the store cannot be listed. A failure of
/// either, and each draft the sweep passed over, is said to the journal.
pub async fn swept(store: Store) -> Vec<(String, SystemTime)> {
    let sweeping = store.clone();
    let swept = gio::spawn_blocking(move || {
        sweeping
            .swept()
            .map(|swept| swept.unswept)
            .map_err(|error| failure(&error))
    })
    .await;
    match joined(swept) {
        Ok(unswept) => {
            for error in &unswept {
                atomos_journal::say(
                    Priority::Warning,
                    &TEXT_EDITOR_DRAFTS_NOT_SWEPT,
                    format_args!(
                        "the drafts could not be swept: {}",
                        atomos_desktop_kit::journal::said(error)
                    ),
                );
            }
        }
        Err(error) => atomos_journal::say(
            Priority::Warning,
            &TEXT_EDITOR_DRAFTS_NOT_SWEPT,
            format_args!(
                "the drafts could not be swept: {}",
                atomos_desktop_kit::journal::said(&error)
            ),
        ),
    }
    let listed = gio::spawn_blocking(move || {
        store
            .listed()
            .map(|listed| {
                listed
                    .into_iter()
                    .map(|listed| (listed.draft.word().to_owned(), listed.changed))
                    .collect()
            })
            .map_err(|error| failure(&error))
    })
    .await;
    joined(listed).unwrap_or_else(|error| {
        atomos_journal::say(
            Priority::Warning,
            &TEXT_EDITOR_DRAFTS_NOT_SWEPT,
            format_args!(
                "the drafts could not be listed: {}",
                atomos_desktop_kit::journal::said(&error)
            ),
        );
        Vec::new()
    })
}

#[cfg(test)]
mod tests {
    use atomos_drafts::{Confirmation, Ending, Newer, Store};

    use super::{ended, held, read, swept, written};

    /// A draft's name.
    const ID: &str = "4f9ae3c2-8d1b-4e63-a0f5-0c2b7d1e9a44";

    /// A store in a directory of the test's own, which the test keeps.
    fn store() -> (tempfile::TempDir, Store) {
        let directory = tempfile::TempDir::new()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let store = Store::in_directory(directory.path().join("drafts"));
        (directory, store)
    }

    /// The ending of a draft whose text was saved to a file.
    fn saved() -> Ending {
        Ending::Superseded(Newer::File("file:///home/ada/notes.txt".to_owned()))
    }

    /// `future` run to its end on a main context of its own.
    fn ran<T>(future: impl std::future::Future<Output = T>) -> T {
        glib::MainContext::new().block_on(future)
    }

    /// Verifies: R22.13, REQ-FILE-1. . Technique: state-based testing -- a
    /// draft written, written again, read, listed and ended. Oracle:
    /// specification -- each read finds the last text written, the store
    /// lists the draft while it holds it, and an ended draft is none.
    #[test]
    fn a_document_s_draft_is_written_read_listed_and_ended() {
        let (_directory, store) = store();
        assert!(!ran(held(store.clone(), ID.to_owned())));
        assert_eq!(ran(read(store.clone(), ID.to_owned())).ok(), Some(None));
        assert_eq!(ran(swept(store.clone())), []);
        for text in [&b"first\n"[..], b"second, longer\n"] {
            ran(written(store.clone(), ID.to_owned(), text.to_vec()))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let (read, changed) = ran(read(store.clone(), ID.to_owned()))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .unwrap_or_else(|| panic!("no draft read"));
            assert_eq!(read, text);
            let index = store.directory().join(ID).join(atomos_drafts::INDEX);
            assert_eq!(
                Some(changed),
                std::fs::metadata(index)
                    .and_then(|found| found.modified())
                    .ok()
            );
        }
        assert!(ran(held(store.clone(), ID.to_owned())));
        let index = store.directory().join(ID).join(atomos_drafts::INDEX);
        let changed = std::fs::metadata(index)
            .and_then(|found| found.modified())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(ran(swept(store.clone())), [(ID.to_owned(), changed)]);
        ran(ended(store.clone(), ID.to_owned(), saved()));
        assert!(!ran(held(store.clone(), ID.to_owned())));
        ran(written(store.clone(), ID.to_owned(), b"again".to_vec()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        ran(ended(
            store.clone(),
            ID.to_owned(),
            Ending::Confirmed(Confirmation::given()),
        ));
        assert_eq!(ran(swept(store)), []);
    }

    /// Verifies: R22.13. Technique: fault injection -- a draft whose index
    /// is a folder, beside a draft written. Oracle: specification -- the
    /// sweep passes over the draft it cannot read and goes on: both are
    /// kept and listed, the one it could not read said to the journal.
    #[test]
    fn a_draft_the_sweep_cannot_read_is_kept_and_listed() {
        let (_directory, store) = store();
        ran(written(store.clone(), ID.to_owned(), b"kept\n".to_vec()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let unread = store
            .directory()
            .join("a-folder")
            .join(atomos_drafts::INDEX);
        std::fs::create_dir_all(&unread)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut listed: Vec<String> = ran(swept(store.clone()))
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        listed.sort();
        assert_eq!(listed, [ID, "a-folder"]);
        assert!(unread.is_dir());
        assert_eq!(
            ran(read(store, ID.to_owned()))
                .ok()
                .flatten()
                .map(|(text, _)| text),
            Some(b"kept\n".to_vec())
        );
    }

    /// Verifies: R22.13. Technique: fault injection -- a name no draft may
    /// have, a draft of another app's parts, and a store whose place is a
    /// file. Oracle:
    /// specification -- each write and read refused with the store's words,
    /// a store that cannot be asked holding the draft so that its read says
    /// why, an ending and a sweep that fail said to the journal alone.
    #[test]
    fn what_the_store_refuses_is_said() {
        let (directory, store) = store();
        let refused = ran(written(
            store.clone(),
            "Not A Name".to_owned(),
            b"x".to_vec(),
        ))
        .map(|()| "written")
        .expect_err("a name no draft may have was written");
        assert!(
            refused.message().contains("is not a draft's name"),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(ran(read(store.clone(), "Not A Name".to_owned())).is_err());
        assert!(ran(held(store.clone(), "Not A Name".to_owned())));
        // A draft of another app's parts: no text.
        let other: atomos_drafts::Label = "record"
            .parse()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let name = ID
            .parse()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        store
            .write(
                &name,
                &atomos_drafts::Version::new().with(other, atomos_drafts::Content::New(b"r")),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let textless = ran(read(store.clone(), ID.to_owned()))
            .map(|_| "read")
            .expect_err("a draft without its text was read");
        assert!(
            textless.message().contains("holds no text"),
            "{}",
            atomos_error::said(&textless)
        );
        // A store whose place is a file.
        let blocked = Store::in_directory(directory.path().join("a-file"));
        std::fs::write(directory.path().join("a-file"), b"")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(ran(written(blocked.clone(), ID.to_owned(), b"x".to_vec())).is_err());
        assert!(ran(read(blocked.clone(), ID.to_owned())).is_err());
        assert!(ran(held(blocked.clone(), ID.to_owned())));
        assert_eq!(ran(swept(blocked.clone())), []);
        ran(ended(blocked, ID.to_owned(), saved()));
        ran(ended(store, "Not A Name".to_owned(), saved()));
    }
}
