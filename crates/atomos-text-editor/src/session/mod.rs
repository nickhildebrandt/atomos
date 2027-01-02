// SPDX-License-Identifier: GPL-3.0-or-later

//! The session: the `ViewModel` of the program's documents and of what it
//! keeps between runs (GNOME Text Editor 51.0's `EditorSession`,
//! `src/editor-session.c`, without its windows).
//!
//! The session makes the documents and follows them: it writes each
//! document's draft a moment after its text changes, and decides what a
//! file opens with -- its listed draft, the cursor and language its history
//! remembers, the place the command line asked. What it keeps is the
//! model's [`State`]: the windows and their pages, the drafts a person may
//! reopen, and the documents opened before with their cursor and chosen
//! language, one JSON file written atomically and readable by its owner
//! alone (upstream kept four stores, one of them gvfs metadata). Its open
//! popover's list is [`Session::recents`], a `gio::ListModel`, with
//! `can-clear-history` beside it.
//!
//! The session holds no widget (R4.2). Of the open windows it knows a
//! [`WindowState`] each, which the view makes and keeps current; what it
//! decides for the windows -- which to restore, and with which documents --
//! it returns as values, and what a quit could not keep as an error, which
//! the view shows ([`crate::application::Windows`]).
//!
//! What a window is being opened with -- the files a command names, a
//! window of the session file being restored -- the session keeps from the
//! moment it is taken until the window holds it ([`Opening`]): the view
//! awaits questions in between (what each file is, which pages can be
//! restored), and a quit, or the last window's closing, then writes it as
//! a window of its own, which the next start restores.
//!
//! The drafts are the app's store of unsaved work's ([`crate::drafts`]),
//! which removes only what no draft is; a draft goes only as the program
//! ends it, because its text is its file's or nothing, or because the
//! person was asked and agreed. A draft the session file does not name --
//! the file refused, or a draft whose ending was cut short -- is offered
//! in the open popover rather than deleted: nothing typed is lost to a
//! rule of the program's (D-20261224-1434-7). A session file that cannot
//! be read is set aside, not written over.
//!
//! Nor is a session file written over before it is read: the session holds
//! nothing of it until then ([`Held`]), and no draft is written; no window
//! is made before ([`crate::application::Windows`]). A quit meanwhile does
//! not wait for a slow read: what is being opened -- a command's files --
//! goes into a pending session beside the file, under a name of this
//! process's own, which the next start takes into the session it reads,
//! and which is deleted once the session file holds it.
//!
//! A process that ignores the session, or runs on its own, neither restores
//! nor writes it.

mod imp;
mod window_state;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::time::{Duration, SystemTime};

use atomos_drafts::{Confirmation, Ending};
use atomos_journal::message::text_editor::{
    TEXT_EDITOR_PENDING_NOT_TAKEN, TEXT_EDITOR_PRIVACY_SETTINGS_UNREAD,
    TEXT_EDITOR_SESSION_NOT_READ, TEXT_EDITOR_SESSION_NOT_SET_ASIDE,
};
use atomos_text_editor_model::arguments::Target;
use atomos_text_editor_model::session::{
    self as model, Draft, DraftId, Encoding, Held, Item, Language, Selection, Stamp, State, Title,
    Uri, Write,
};
use glib::subclass::prelude::*;
use sourceview5::prelude::*;

use crate::consent::Consent;
use crate::document::Document;
use crate::recent::Recent;

pub use window_state::WindowState;

/// How long the session waits after a change before it writes its file.
pub const WRITE_PAUSE: Duration = Duration::from_secs(1);

/// How often a write of the session file asked while another runs looks
/// whether its turn has come.
const WRITE_TURN: Duration = Duration::from_millis(20);

/// The privacy settings' schema, and the key that says whether recent files
/// are remembered.
const PRIVACY: (atomos_namespace::ReverseDomainName, &str) = (
    atomos_namespace::ReverseDomainName::standard(
        atomos_namespace::Standard::Gnome,
        "org.gnome.desktop.privacy",
    ),
    "remember-recent-files",
);

/// The name a session file that could not be read is set aside under,
/// beside it: the next written session does not write over it, and one
/// refused later takes its place.
pub const REFUSED_FILE_NAME: &str = "session.json.refused";

glib::wrapper! {
    /// The program's documents, and what it keeps between runs.
    pub struct Session(ObjectSubclass<imp::Session>);
}

/// The documents of a window the session restores, as it decided them.
#[derive(Debug, Default)]
pub struct Restored {
    /// The documents, in the window's order, each being read.
    pub documents: Vec<Document>,
    /// The document the window showed.
    pub shown: Option<Document>,
    /// The folder of the window's last page whose file is a folder -- a
    /// command's, kept while it was being asked what it is -- which the
    /// window's folder pane shows, as the command would have.
    pub folder: Option<gio::File>,
}

/// What a window is being opened with, which the session keeps meanwhile.
#[derive(Debug, Clone)]
enum Opened {
    /// A window of the session file, being restored.
    Restoring(model::Window),
    /// The files a command named, each a page or the folder pane's folder
    /// once it is known which.
    Files(Vec<gio::File>),
}

/// What a window is being opened with, which the session keeps -- in each
/// session file it writes, as a window of its own after the open ones --
/// from the moment the opening is taken until this is dropped, by when the
/// window holds it: a quit, or the last window's closing, while the view
/// awaits keeps it for the next start.
#[derive(Debug)]
#[must_use = "the session keeps what is being opened only while it is held"]
pub struct Opening {
    /// The session that keeps it.
    session: glib::WeakRef<Session>,
    /// Its number among the session's openings.
    number: u64,
}

impl Drop for Opening {
    fn drop(&mut self) {
        if let Some(session) = self.session.upgrade() {
            session
                .imp()
                .openings
                .borrow_mut()
                .retain(|(number, _)| *number != self.number);
        }
    }
}

/// What a quit could not keep: what the person reads of each draft and of
/// the session file not written, in order. The program stays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unkept(pub Vec<String>);

impl Unkept {
    /// What the person reads under the alert's heading: each failure, a
    /// blank line between two.
    #[must_use]
    pub fn told(&self) -> String {
        self.0.join("\n\n")
    }
}

impl Session {
    /// The session of the preferences `settings`, kept under `directory`,
    /// its drafts in the store of unsaved work in the directory `drafts`.
    #[must_use]
    pub fn new(settings: &gio::Settings, directory: &Path, drafts: &Path) -> Self {
        let session: Self = glib::Object::builder()
            .property("settings", settings)
            .build();
        let _ = session.imp().directory.set(directory.to_owned());
        let _ = session.imp().drafts.set(drafts.to_owned());
        let _ = session.imp().privacy.set(privacy_settings(
            gio::SettingsSchemaSource::default().as_ref(),
            &mut atomos_journal::Process,
        ));
        session
    }

    /// Joins the session to the application it keeps running while it
    /// writes.
    pub fn set_application(&self, application: &adw::Application) {
        self.imp().application.set(Some(application));
    }

    /// The application the session is joined to.
    #[must_use]
    pub fn application(&self) -> Option<adw::Application> {
        self.imp().application.upgrade()
    }

    /// The open popover's list of recent documents and drafts.
    #[must_use]
    pub fn recents(&self) -> gio::ListModel {
        self.imp().recents.clone().upcast()
    }

    /// Where the store of unsaved work keeps the drafts.
    #[must_use]
    pub fn drafts_directory(&self) -> PathBuf {
        self.imp().drafts.get().cloned().unwrap_or_default()
    }

    /// The store of unsaved work the drafts are written to.
    fn drafts(&self) -> atomos_drafts::Store {
        atomos_drafts::Store::in_directory(self.drafts_directory())
    }

    /// Where the session file is kept.
    fn directory(&self) -> PathBuf {
        self.imp().directory.get().cloned().unwrap_or_default()
    }

    /// A window opened: the session keeps `window`'s state, refills the
    /// open popover as its documents change, writes the session again as
    /// its folder changes -- a folder opened is restored after a crash too
    /// -- and where the last window's closing ended it.
    pub fn add_window(&self, window: &WindowState) {
        let handler = window.documents().connect_items_changed(glib::clone!(
            #[weak(rename_to = session)]
            self,
            move |_, _, removed, _| {
                session.refresh_recents();
                if removed > 0 {
                    session.queue_write();
                }
            }
        ));
        let folder = window.connect_folder_notify(glib::clone!(
            #[weak(rename_to = session)]
            self,
            move |_| session.queue_write()
        ));
        self.imp()
            .windows
            .borrow_mut()
            .push((window.clone(), handler, folder));
        self.imp().ended.set(false);
        self.imp().closed_written.set(false);
        self.imp().closed_last.replace(None);
    }

    /// A window went: the session no longer keeps `window`'s state, and the
    /// open popover lists what it showed; one it does not keep is left
    /// alone.
    pub fn remove_window(&self, window: &WindowState) {
        let (gone, kept): (Vec<_>, Vec<_>) = self
            .imp()
            .windows
            .take()
            .into_iter()
            .partition(|(known, _, _)| known == window);
        self.imp().windows.replace(kept);
        let removed = !gone.is_empty();
        for (state, handler, folder) in gone {
            state.documents().disconnect(handler);
            state.disconnect(folder);
        }
        // Its documents are open no more: the open popover lists their
        // drafts.
        if removed {
            self.refresh_recents();
        }
    }

    /// Every open document, window by window.
    fn documents(&self) -> Vec<Document> {
        self.imp()
            .windows
            .borrow()
            .iter()
            .flat_map(|(window, _, _)| window.shown())
            .collect()
    }

    /// Notes that the command line asked `file`'s cursor to be at `target`.
    pub fn open_at(&self, file: &gio::File, target: Target) {
        self.imp()
            .positions
            .borrow_mut()
            .push((file.clone(), target));
    }

    /// Moves `document`'s cursor where the command line asked for `file`,
    /// once; whether it was asked.
    #[must_use = "a document read places its history's cursor where none was asked"]
    pub fn place_requested(&self, document: &Document, file: &gio::File) -> bool {
        let target = {
            let mut positions = self.imp().positions.borrow_mut();
            let found = positions.iter().position(|(asked, _)| asked.equal(file));
            found.map(|index| positions.remove(index).1)
        };
        if let Some(target) = target {
            document.place_cursor_at(target);
            true
        } else {
            false
        }
    }

    /// Reads the session file and keeps the drafts in order -- what no
    /// draft is swept away, and a draft no page and no list names offered,
    /// as every one is where the file was refused -- and returns the
    /// windows to restore, in
    /// the order to open them: none where this process does not keep the
    /// session. Each is kept, from the moment the file is read, until its
    /// [`Opening`] is dropped. The view restores them, each with
    /// [`Self::restored_documents`], dropping its opening once the window
    /// holds it, and then calls [`Self::begin`].
    ///
    /// The pending sessions beside the file are taken into it
    /// ([`State::merge`]). Until all is read, the session is held unread,
    /// and not written over (see [`Held`]). A session this process does
    /// not keep starts empty, and is never written.
    pub async fn restoration(&self) -> Vec<(model::Window, Opening)> {
        if !self.kept() {
            self.imp().held.replace(Held::Read(State::default()));
            return Vec::new();
        }
        let read = self.read_state().await;
        let refused = read.is_none();
        let mut state = read.unwrap_or_default();
        self.take_pending(&mut state).await;
        let restoring: Vec<(model::Window, Opening)> = state
            .restoration(self.restore_pages())
            .windows
            .into_iter()
            .map(|kept| (kept.clone(), self.held(Opened::Restoring(kept.clone()))))
            .collect();
        self.imp().held.replace(Held::Read(state));
        // Listed once the pending sessions are taken in, while no document
        // of this process is made yet: a draft the listing finds is one a
        // session names or no session's.
        let held = crate::drafts::swept(self.drafts()).await;
        if let Some(state) = self.imp().held.borrow_mut().state_mut() {
            let unnamed: Vec<(String, SystemTime)> = if refused {
                held
            } else {
                let unnamed = state.unnamed_drafts(held.iter().map(|(name, _)| name.as_str()));
                held.iter()
                    .filter(|(name, _)| unnamed.contains(&name.as_str()))
                    .cloned()
                    .collect()
            };
            adopt_drafts(state, &unnamed);
        }
        restoring
    }

    /// Opens `files`, a command's: the session keeps them -- each a page
    /// as [`Self::open_file`] would open it, a folder as the folder pane's
    /// once restored (see [`Self::restored_documents`]) -- until the
    /// opening is dropped, once the view has asked what each is and given
    /// it a page or its folder pane.
    pub fn opening(&self, files: &[gio::File]) -> Opening {
        self.held(Opened::Files(files.to_vec()))
    }

    /// Keeps `opened` until the opening returned is dropped.
    fn held(&self, opened: Opened) -> Opening {
        let imp = self.imp();
        let number = imp.next_opening.get();
        imp.next_opening.set(number.wrapping_add(1));
        imp.openings.borrow_mut().push((number, opened));
        Opening {
            session: self.downgrade(),
            number,
        }
    }

    /// The windows are restored: from now on the session is written as it
    /// changes, and the open popover lists what is not open.
    pub fn begin(&self) {
        if !self.imp().started.replace(true) {
            self.notify_started();
        }
        self.refresh_recents();
        self.queue_write();
    }

    /// Reads the session file; a file that is not there is an empty
    /// session. A file that is there but cannot be read -- its information
    /// asked with any error but its absence, its bytes, its form -- or is
    /// refused, is none: the journal says why, and the file is set aside
    /// under [`REFUSED_FILE_NAME`] rather than written over. Where it cannot
    /// be set aside, no session file is written while it stays in its place
    /// (see [`Self::write`]).
    async fn read_state(&self) -> Option<State> {
        let file = gio::File::for_path(self.directory().join(model::FILE_NAME));
        let size = file
            .query_info_future(
                "standard::size",
                gio::FileQueryInfoFlags::NONE,
                glib::Priority::DEFAULT,
            )
            .await
            // Read as an attribute: GIO answers a file whose folder may not
            // be searched without its size, which `g_file_info_get_size`
            // asks with a critical.
            .map(|info| info.attribute_uint64(gio::FILE_ATTRIBUTE_STANDARD_SIZE));
        let failure: Box<dyn std::error::Error> = match size {
            Ok(size) if usize::try_from(size).is_ok_and(|size| size <= model::LARGEST_FILE) => {
                match file.load_contents_future().await {
                    Ok((bytes, _)) => match model::read(&bytes) {
                        Ok(state) => return Some(state),
                        Err(error) => Box::new(error),
                    },
                    Err(error) => Box::new(error),
                }
            }
            Ok(size) => Box::new(model::Error::TooLarge {
                length: usize::try_from(size).unwrap_or(usize::MAX),
            }),
            Err(error) if error.matches(gio::IOErrorEnum::NotFound) => {
                return Some(State::default());
            }
            Err(error) => Box::new(error),
        };
        atomos_journal::say(
            atomos_journal::Priority::Warning,
            &TEXT_EDITOR_SESSION_NOT_READ,
            format_args!(
                "the session could not be read: {}",
                atomos_desktop_kit::journal::said(&*failure)
            ),
        );
        if let Err(error) = self.set_aside().await {
            atomos_journal::say(
                atomos_journal::Priority::Warning,
                &TEXT_EDITOR_SESSION_NOT_SET_ASIDE,
                format_args!(
                    "the refused session could not be set aside as {REFUSED_FILE_NAME}: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
            self.imp().refused_in_place.set(true);
        }
        None
    }

    /// Sets the session file, which was refused, aside under
    /// [`REFUSED_FILE_NAME`]; an earlier refused file gives way to it.
    async fn set_aside(&self) -> Result<(), glib::Error> {
        let aside = gio::File::for_path(self.directory().join(REFUSED_FILE_NAME));
        let _ = aside.delete_future(glib::Priority::DEFAULT).await;
        gio::File::for_path(self.directory().join(model::FILE_NAME))
            .set_display_name_future(REFUSED_FILE_NAME, glib::Priority::DEFAULT)
            .await
            .map(|_| ())
    }

    /// Takes into `state` each pending session beside the session file
    /// (see [`State::merge`]), noted to be deleted once the session file
    /// holds it. One that cannot be read is set aside under its name and
    /// `.refused`, and the journal says why, as it says the windows the
    /// session's bounds leave out.
    async fn take_pending(&self, state: &mut State) {
        let directory = gio::File::for_path(self.directory());
        let mut names: Vec<String> = children(&directory)
            .await
            .into_iter()
            .filter(|name| model::is_pending(name))
            .collect();
        names.sort();
        for name in names {
            let path = self.directory().join(&name);
            let reading = path.clone();
            let read = crate::worker::joined(
                gio::spawn_blocking(move || {
                    crate::worker::regular_file(
                        &reading,
                        model::LARGEST_FILE,
                        crate::worker::Link::Refused,
                    )
                })
                .await,
            );
            // Gone, or no regular file: no pending session of a program's.
            let Some(bytes) = read.transpose() else {
                continue;
            };
            let read = bytes
                .map_err(|error| atomos_desktop_kit::journal::said(&error))
                .and_then(|bytes| {
                    model::read_pending(&bytes)
                        .map_err(|error| atomos_desktop_kit::journal::said(&error))
                });
            let refusal = match read {
                Ok(pending) => {
                    let left_out = state.merge(pending);
                    if left_out > 0 {
                        say_pending(&format!(
                            "windows past the session's room, left out: {left_out}"
                        ));
                    }
                    self.imp().pending_files.borrow_mut().push(path);
                    continue;
                }
                Err(refusal) => refusal,
            };
            let aside = format!("{name}.refused");
            let set_aside = directory
                .child(&name)
                .set_display_name_future(&aside, glib::Priority::DEFAULT)
                .await
                .map_or_else(
                    |error| {
                        format!(
                            "it stays, not set aside: {}",
                            atomos_desktop_kit::journal::said(&error)
                        )
                    },
                    |_| "it is set aside under its name and .refused".to_owned(),
                );
            say_pending(&format!("{refusal}; {set_aside}"));
        }
    }

    /// The documents of `kept`, a window of the session file, each being
    /// read: each page whose file exists or that has a draft or no file,
    /// with its character set, language and selection; a page without a
    /// draft whose file is a folder is the folder pane's instead. A window
    /// left without documents is the view's to give a new one.
    pub async fn restored_documents(&self, kept: &model::Window) -> Restored {
        let mut restored = Restored::default();
        let mut found = Vec::new();
        for kept_page in &kept.pages {
            match self.restorable(kept_page).await {
                Restorable::Page => found.push(kept_page),
                Restorable::Folder(folder) => restored.folder = Some(folder),
                Restorable::Nothing => {}
            }
        }
        // Made after every question, with no wait between: each document's
        // read starts once the view has given it a page.
        for kept_page in found {
            let file = kept_page
                .uri
                .as_ref()
                .map(|uri| gio::File::for_uri(uri.as_str()));
            let document = self.restored_document(kept_page.draft.as_str(), file.as_ref());
            if let Some(encoding) = &kept_page.encoding {
                document.set_charset(encoding.as_str().to_owned());
            }
            self.read_restored(
                &document,
                kept_page.language.clone(),
                Some(kept_page.selection),
            );
            if kept_page.active {
                restored.shown = Some(document.clone());
            }
            restored.documents.push(document);
        }
        restored
    }

    /// How `kept_page` is restored: as a page where it has a draft, or its
    /// file exists and is no folder; as the folder pane's folder where its
    /// file is one -- a command's, kept while it was being asked what it is
    /// --; a page of neither has nothing to show.
    async fn restorable(&self, kept_page: &model::Page) -> Restorable {
        if crate::drafts::held(self.drafts(), kept_page.draft.as_str().to_owned()).await {
            return Restorable::Page;
        }
        let Some(uri) = &kept_page.uri else {
            return Restorable::Nothing;
        };
        let file = gio::File::for_uri(uri.as_str());
        match kind(&file).await {
            Some(gio::FileType::Directory) => Restorable::Folder(file),
            Some(_) => Restorable::Page,
            None => Restorable::Nothing,
        }
    }

    /// A new, empty document, followed.
    #[must_use]
    pub fn new_document(&self) -> Document {
        let document = Document::new(&self.drafts_directory());
        self.follow(&document);
        document
    }

    /// The document of the draft `id`, of `file` where it has one, followed:
    /// as the list says its draft is -- a remnant where its draft holds one
    /// (see [`Document::remnant`]), showing bytes as their codes where its
    /// draft does (see [`Document::shows_codes`]), and with the stamp of its
    /// file as the
    /// person last read or saved it, which its read compares the file with
    /// (see [`Document::stamp`]). A draft the list does not hold, or holds
    /// without a stamp, has none: its file, where it is there, is told
    /// changed.
    fn restored_document(&self, id: &str, file: Option<&gio::File>) -> Document {
        let listed = DraftId::from_str(id).ok().and_then(|id| {
            let held = self.imp().held.borrow();
            held.state()
                .and_then(|state| state.drafts.get(&id))
                .cloned()
        });
        let stamp = listed
            .as_ref()
            .and_then(|draft| draft.stamp.clone())
            .map(String::from);
        let document = Document::restored(&self.drafts_directory(), id, file, stamp);
        let (remnant, codes) = listed.map_or((false, false), |draft| (draft.remnant, draft.codes));
        if remnant {
            document.mark_remnant();
        }
        if codes {
            document.mark_codes();
        }
        self.follow(&document);
        document
    }

    /// Reads `document`, which a draft restores, in `language` where one
    /// was chosen, and selects `selection` once it is read; the session
    /// file keeps its page meanwhile (see [`kept_window`]).
    fn read_restored(
        &self,
        document: &Document,
        language: Option<Language>,
        selection: Option<Selection>,
    ) {
        let session = self.clone();
        let document = document.clone();
        glib::spawn_future_local(async move {
            let _ = document
                .load(Consent::while_unchanged(&document), language.as_ref())
                .await;
            if let Some(selection) = selection {
                document.restore_selection(selection);
            }
            session.refresh_recents();
        });
    }

    /// The document `file` opens as, read in `encoding` where given: from
    /// its listed draft where it has one, with the cursor the command line
    /// asked or the history remembers, and the language chosen for it. The
    /// file is visited in the history.
    #[must_use]
    pub fn open_file(&self, file: &gio::File, encoding: Option<&str>) -> Document {
        let uri = Uri::from_str(&file.uri()).ok();
        let (draft, language, cursor) = {
            let held = self.imp().held.borrow();
            let state = held.state();
            let draft = uri
                .as_ref()
                .and_then(|uri| state?.drafts.for_uri(uri))
                .map(|draft| draft.id.clone());
            let recent = uri.as_ref().and_then(|uri| state?.history.get(uri));
            (
                draft,
                recent.and_then(|recent| recent.language.clone()),
                recent.and_then(|recent| recent.cursor),
            )
        };
        let document = if let Some(id) = &draft {
            self.restored_document(id.as_str(), Some(file))
        } else {
            let document = Document::for_file(&self.drafts_directory(), file);
            self.follow(&document);
            document
        };
        if let (Some(uri), Some(state)) = (&uri, self.imp().held.borrow_mut().state_mut()) {
            state.history.visit(uri, now());
        }
        let session = self.clone();
        let file = file.clone();
        let encoding = encoding.map(str::to_owned);
        let opened = document.clone();
        glib::spawn_future_local(async move {
            let loaded = opened
                .load_in(
                    Consent::while_unchanged(&opened),
                    language.as_ref(),
                    encoding.as_deref(),
                )
                .await;
            if loaded.is_ok()
                && !session.place_requested(&opened, &file)
                && let Some(cursor) = cursor
            {
                opened.restore_selection(Selection {
                    insert: cursor,
                    bound: cursor,
                });
            }
            session.refresh_recents();
            session.queue_write();
        });
        document
    }

    /// The document of an entry of the open popover that is a draft, `id`,
    /// of `file` where it has one, being read.
    #[must_use]
    pub fn open_draft(&self, id: &str, file: Option<&gio::File>) -> Document {
        let document = self.restored_document(id, file);
        self.read_restored(&document, None, None);
        document
    }

    /// Follows `document`: its draft written a moment after its text
    /// changes, and the session's list kept with its drafts.
    fn follow(&self, document: &Document) {
        document.connect_remnant_notify(glib::clone!(
            #[weak(rename_to = session)]
            self,
            move |document| session.listing_changed(document)
        ));
        document.connect_stamp_notify(glib::clone!(
            #[weak(rename_to = session)]
            self,
            move |document| session.listing_changed(document)
        ));
        let weak = self.downgrade();
        document.connect_changed(move |document| {
            if let Some(session) = weak.upgrade() {
                session.queue_draft(document);
            }
        });
        let weak = self.downgrade();
        document.connect_loading_notify(move |document| {
            if let Some(session) = weak.upgrade() {
                session.reading_changed(document);
            }
        });
        let weak = self.downgrade();
        document.connect_local("draft-written", false, move |values| {
            if let (Some(session), Some(Ok(document))) = (
                weak.upgrade(),
                values.first().map(glib::Value::get::<Document>),
            ) {
                session.draft_written(&document);
            }
            None
        });
        let weak = self.downgrade();
        document.connect_local("draft-discarded", false, move |values| {
            if let (Some(session), Some(Ok(document))) = (
                weak.upgrade(),
                values.first().map(glib::Value::get::<Document>),
            ) {
                session.draft_discarded(&document);
            }
            None
        });
    }

    /// `document` began or ended a read, during which its changes write no
    /// draft. A read that ends with text due a draft -- held nowhere else:
    /// standard input's, or what a page whose read found neither draft nor
    /// file holds -- has it queued, as a change would.
    fn reading_changed(&self, document: &Document) {
        if !document.loading() && document.needs_draft() && document.draft_due() {
            self.queue_draft(document);
        }
    }

    /// Writes `document`'s draft the preferences' delay after the first
    /// edit its last draft does not hold (R22.13): the timer is armed at
    /// that edit, to the millisecond, and later edits move it not, so that
    /// typing without a pause is drafted all along (`keeping`); the program
    /// held until the draft is written, and again a delay later where the
    /// write failed, until one succeeds. Never after the document's read
    /// failed, which would write the text it held, not the file's, over a
    /// draft that may hold the person's, nor while it is being read -- read
    /// again through a slow address, say --, whose end replaces the text; nor before the session file is read, whose
    /// listing the draft needs to be found again (see
    /// [`Self::list_first_draft`]).
    fn queue_draft(&self, document: &Document) {
        if !self.kept()
            || self.imp().held.borrow().state().is_none()
            || document.loading()
            || document.read_failed()
        {
            return;
        }
        let id = document.draft_id();
        let weak = document.downgrade();
        let session = self.downgrade();
        let key = id.clone();
        self.arm_draft(id, move || {
            let Some(session) = session.upgrade() else {
                return;
            };
            session.imp().draft_timeouts.borrow_mut().remove(&key);
            // A read that failed in the meantime keeps the draft too;
            // one that runs writes nothing, and queues the draft again
            // as it ends where its text is due one
            // (`Self::reading_changed`).
            let Some(document) = weak
                .upgrade()
                .filter(|document| !document.read_failed() && !document.loading())
            else {
                return;
            };
            let hold = session.application().map(|application| application.hold());
            glib::spawn_future_local(async move {
                session.list_first_draft(&document).await;
                let failed_before = document.draft_failure().is_some();
                if let Err(error) = document.write_draft().await {
                    // Said once as it begins to fail; the banner over
                    // the page says it until a write succeeds.
                    if !failed_before {
                        crate::journal::draft_not_written(format_args!(
                            "the draft of a document could not be written: {}",
                            atomos_desktop_kit::journal::said(&error)
                        ));
                    }
                    // Tried again a delay later, with no edit needed:
                    // the text is kept as soon as the store takes it.
                    session.queue_draft(&document);
                }
                drop(hold);
            });
        });
    }

    /// Arms the timer of the draft `id` where none is armed: GLib's precise
    /// one (`crate::keeping::timer`), due the preferences' delay from now,
    /// the first edit no draft holds, which runs `run`; a timer armed
    /// already moves not, and `run` is dropped (`keeping`).
    fn arm_draft(&self, id: String, run: impl FnOnce() + 'static) {
        let delay = crate::settings::auto_save_delay(&self.settings());
        self.imp()
            .draft_timeouts
            .borrow_mut()
            .entry(id)
            .or_default()
            .arm_from_first_edit(delay, |wait| crate::keeping::timer(wait, run));
    }

    /// Before the first draft of `document` is written, the session file
    /// lists it: a draft written before its session lists it would be
    /// deleted as no one's at the next start, were the program to end in
    /// between. Not after the shutdown write, which is the last.
    async fn list_first_draft(&self, document: &Document) {
        let listed = self.lists_draft(document);
        if listed || !self.kept() || self.imp().ended.get() || !document.draft_due() {
            return;
        }
        self.list_draft(document);
        if let Err(error) = self.write(false, None).await {
            crate::journal::session_not_written(
                atomos_journal::Priority::Warning,
                format_args!(
                    "the session could not be written: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
        }
    }

    /// Lists `document`'s draft in the session with its title and file, or
    /// updates them; a draft the full list cannot take is noted, and quitting
    /// says it (see [`Self::quit`]).
    fn list_draft(&self, document: &Document) {
        let Ok(id) = DraftId::from_str(&document.draft_id()) else {
            return;
        };
        let draft = Draft {
            id,
            title: Title::from_str(&document.title()).ok(),
            uri: document
                .file()
                .and_then(|file| Uri::from_str(&file.uri()).ok()),
            // A stamp no session holds -- too long, or not printable ASCII,
            // as no local file's is -- is listed as none: the file is told
            // changed as the draft is read back, never taken as unchanged.
            stamp: document
                .stamp()
                .and_then(|stamp| Stamp::from_str(&stamp).ok()),
            stashed: now(),
            remnant: document.remnant(),
            codes: document.shows_codes(),
        };
        let listed = self
            .imp()
            .held
            .borrow_mut()
            .state_mut()
            .map(|state| state.drafts.stash(draft));
        let mut unlisted = self.imp().unlisted.borrow_mut();
        match listed {
            Some(Err(full)) => {
                crate::journal::draft_not_listed(format_args!(
                    "the draft of a document is not listed: {}",
                    atomos_desktop_kit::journal::said(&full)
                ));
                unlisted.insert(document.draft_id());
            }
            // Listed once the list has room: the quit keeps it again. An
            // unread session lists nothing, and writes no draft (see
            // [`Self::queue_draft`]).
            _ => {
                unlisted.remove(&document.draft_id());
            }
        }
    }

    /// Whether the session lists `document`'s draft.
    fn lists_draft(&self, document: &Document) -> bool {
        DraftId::from_str(&document.draft_id()).is_ok_and(|id| {
            self.imp()
                .held
                .borrow()
                .state()
                .is_some_and(|state| state.drafts.get(&id).is_some())
        })
    }

    /// `document` became a remnant, or is one no more, or its file was
    /// read or written, which changed its stamp: a draft the session lists
    /// says so at the next write, so that a draft read back is what its
    /// document was, and is compared with its file as the person last read
    /// or saved it; one not listed yet is listed with it as it is written.
    fn listing_changed(&self, document: &Document) {
        let listed = self.lists_draft(document);
        if listed {
            self.list_draft(document);
            self.queue_write();
        }
    }

    /// A draft was written: the session lists it.
    fn draft_written(&self, document: &Document) {
        self.list_draft(document);
        self.queue_write();
    }

    /// A draft was deleted: the session no longer lists it.
    fn draft_discarded(&self, document: &Document) {
        self.imp()
            .unlisted
            .borrow_mut()
            .remove(&document.draft_id());
        if let (Ok(id), Some(state)) = (
            DraftId::from_str(&document.draft_id()),
            self.imp().held.borrow_mut().state_mut(),
        ) {
            state.drafts.remove(&id);
        }
        self.cancel_queued_draft(document);
        self.refresh_recents();
        self.queue_write();
    }

    /// Cancels the pending write of `document`'s draft, if any.
    fn cancel_queued_draft(&self, document: &Document) {
        let armed = self
            .imp()
            .draft_timeouts
            .borrow_mut()
            .remove(&document.draft_id())
            .and_then(|mut keeping| keeping.take());
        if let Some(source) = armed {
            source.remove();
        }
    }

    /// A page closes: its document's cursor and chosen language are
    /// remembered, its file kept for reopening, its pending draft dropped,
    /// and a draft it no longer needs deleted: its text is its file's, or
    /// it is an empty draft.
    pub fn document_closed(&self, document: &Document) {
        self.remember(document);
        if let Some(file) = document.file() {
            let mut closed = self.imp().closed.borrow_mut();
            closed.retain(|known| !known.equal(&file));
            closed.push(file);
        }
        self.cancel_queued_draft(document);
        discard_stale_draft(document);
    }

    /// The file of the page closed last that is not open again, taken from
    /// the list of closed pages (upstream compared documents by their
    /// addresses, so a reopened document's entry was never found again,
    /// #104).
    pub fn reopenable(&self) -> Option<gio::File> {
        let open: Vec<gio::File> = self.documents().iter().filter_map(Document::file).collect();
        loop {
            let file = self.imp().closed.borrow_mut().pop()?;
            if !open.iter().any(|shown| shown.equal(&file)) {
                return Some(file);
            }
        }
    }

    /// Remembers in the history where `document`'s cursor is and the
    /// language a person chose.
    fn remember(&self, document: &Document) {
        let Some(uri) = document
            .file()
            .and_then(|file| Uri::from_str(&file.uri()).ok())
        else {
            return;
        };
        let cursor = document.kept_selection().insert;
        // A document is of a session read: none is made before.
        if let Some(state) = self.imp().held.borrow_mut().state_mut() {
            if !state.history.remember_cursor(&uri, cursor) {
                state.history.visit(&uri, now());
                state.history.remember_cursor(&uri, cursor);
            }
            if let Some(language) = document.language_choice() {
                state.history.remember_language(&uri, Some(language));
            }
        }
    }

    /// A window closed: its documents' cursors are remembered, the drafts
    /// they no longer need deleted, and where it was the last, the session
    /// is written as ended, with it -- unless its closing wrote it already
    /// ([`Self::closing_last`]).
    pub fn window_closed(&self, window: &WindowState) {
        if self.is_last(window) && self.imp().closed_written.replace(false) {
            self.remove_window(window);
            return;
        }
        self.closing(window);
        if self.is_last(window) {
            // The session written as ended keeps the last window's pages,
            // which the next start restores: they are taken now, before the
            // window leaves (upstream, `editor-session.c:1035-1053`).
            let windows = self.kept_windows();
            self.imp().closed_last.replace(Some(windows.clone()));
            self.remove_window(window);
            self.write_now(true, Some(windows));
        } else {
            self.remove_window(window);
            self.queue_write();
        }
    }

    /// Whether `window` is the one window the session keeps.
    fn is_last(&self, window: &WindowState) -> bool {
        self.imp()
            .windows
            .borrow()
            .iter()
            .all(|(known, _, _)| known == window)
    }

    /// What a window's closing keeps of it: its documents' cursors; the
    /// drafts they no longer need are deleted.
    fn closing(&self, window: &WindowState) {
        for document in window.shown() {
            self.remember(&document);
            discard_stale_draft(&document);
        }
    }

    /// The last window closes, where this process keeps the session: what
    /// it returns writes every draft of its pages, and the session file
    /// last, as ended, keeping the window's pages for the next start --
    /// before the window goes. It ends in what could not be kept, as a
    /// quit does ([`Self::quit`]): the window then stays, and the session
    /// runs on, written as it changes. Nothing where the session is not
    /// kept, quits already, or `window` is not its last.
    #[must_use = "the closing writes nothing until it is awaited"]
    pub fn closing_last(
        &self,
        window: &WindowState,
    ) -> Option<impl Future<Output = Result<(), Unkept>> + use<>> {
        let imp = self.imp();
        if !self.kept() || imp.quitting.get() || !self.is_last(window) {
            return None;
        }
        imp.ended.set(true);
        self.cancel_queued_write();
        let session = self.clone();
        let window = window.clone();
        let hold = self.application().map(|application| application.hold());
        Some(async move {
            let mut unkept = Vec::new();
            for document in window.shown() {
                if document.is_modified() && !document.read_failed() && !document.loading() {
                    unkept.extend(session.drafted_at_quit(&document).await);
                }
            }
            session.closing(&window);
            let windows = session.kept_windows();
            if let Err(error) = session.write(true, Some(windows.clone())).await {
                crate::journal::session_not_written(
                    atomos_journal::Priority::Error,
                    format_args!(
                        "the session could not be written as its last window closed: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
                unkept.push(error.told());
            }
            drop(hold);
            if unkept.is_empty() {
                session.imp().closed_written.set(true);
                // A later write of no window -- a quit's -- keeps it.
                session.imp().closed_last.replace(Some(windows));
                return Ok(());
            }
            session.imp().ended.set(false);
            session.queue_write();
            Err(Unkept(unkept))
        })
    }

    /// The last window, its session written as ended before it went, stays
    /// after all -- a page changed meanwhile is asked about --: the session
    /// runs on, written as it changes.
    pub fn closing_undone(&self) {
        self.imp().closed_written.set(false);
        self.imp().closed_last.replace(None);
        self.imp().ended.set(false);
        self.queue_write();
    }

    /// Quits, where this process keeps the session: every draft written and
    /// the session file last, as ended, and then the application. What it
    /// returns does the writing; nothing where the session is joined to no
    /// application or quits already. It ends in what could not be kept -- a
    /// draft or the session not written, a draft not listed as the list is
    /// full -- and the session then runs on, written as it changes, and the
    /// application with it (upstream quit and kept the failure to its log).
    /// The pending write of the session is cancelled at once.
    #[must_use = "the quit writes nothing until it is awaited"]
    pub fn quit(&self) -> Option<impl Future<Output = Result<(), Unkept>> + use<>> {
        let application = self.application()?;
        let imp = self.imp();
        if imp.quitting.replace(true) {
            return None;
        }
        // The shutdown write is the last: no autosave is queued after it,
        // and the one pending is cancelled.
        imp.ended.set(true);
        self.cancel_queued_write();
        let session = self.clone();
        let hold = application.hold();
        Some(async move {
            let mut unkept = Vec::new();
            for document in session.documents() {
                session.remember(&document);
                // A document being read keeps its draft as it is, and its
                // page is kept with it (see [`kept_window`]).
                if document.is_modified() && !document.read_failed() && !document.loading() {
                    unkept.extend(session.drafted_at_quit(&document).await);
                } else {
                    discard_stale_draft(&document);
                }
            }
            if let Err(error) = session.write(true, None).await {
                crate::journal::session_not_written(
                    atomos_journal::Priority::Error,
                    format_args!(
                        "the session could not be written as the program quit: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
                unkept.push(error.told());
            }
            drop(hold);
            if unkept.is_empty() {
                application.quit();
                return Ok(());
            }
            session.imp().quitting.set(false);
            session.imp().ended.set(false);
            Err(Unkept(unkept))
        })
    }

    /// Writes `document`'s draft as the program quits, waiting for one
    /// being written: what the person reads where it is not kept -- the
    /// write failed, or the full list could not take it, which is said in
    /// the person's language -- else nothing.
    async fn drafted_at_quit(&self, document: &Document) -> Option<String> {
        use crate::messages::{self, filled, translated};
        let told = |why: &str| filled(messages::DRAFT_UNKEPT, &[&document.title(), why]);
        if let Err(error) = document.write_draft().await {
            crate::journal::draft_not_written(format_args!(
                "the draft of a document could not be written as the program quit: {}",
                atomos_desktop_kit::journal::said(&error)
            ));
            return Some(told(&atomos_error::said(&error)));
        }
        self.imp()
            .unlisted
            .borrow()
            .contains(&document.draft_id())
            .then(|| told(&translated(messages::DRAFTS_FULL)))
    }

    /// Forgets an entry of the open popover that holds no draft: `key` is
    /// its file's URI. An entry that holds a draft is not forgotten so,
    /// which would lose its text: it is deleted only as the person agreed
    /// ([`Self::delete_draft`]).
    pub fn forget(&self, key: &str) {
        if self.draft_of(key).is_some() {
            return;
        }
        if let (Ok(uri), Some(state)) =
            (Uri::from_str(key), self.imp().held.borrow_mut().state_mut())
        {
            state.forget(Some(&uri), None);
        }
        self.refresh_recents();
        self.queue_write();
    }

    /// The draft the open popover's entry `key` holds -- `key` is a file's
    /// URI or a draft's name -- with the title the person knows it by:
    /// its own, else its file's name, else "New Document".
    #[must_use]
    pub fn draft_of(&self, key: &str) -> Option<(DraftId, String)> {
        let held = self.imp().held.borrow();
        let state = held.state()?;
        let draft = match DraftId::from_str(key) {
            Ok(id) => state.drafts.get(&id),
            Err(_) => Uri::from_str(key)
                .ok()
                .and_then(|uri| state.drafts.for_uri(&uri)),
        }?;
        let title = match (&draft.title, &draft.uri) {
            (Some(title), _) => title.as_str().to_owned(),
            (None, Some(uri)) => crate::document::display_name(&gio::File::for_uri(uri.as_str())),
            (None, None) => crate::messages::translated(crate::messages::NEW_DOCUMENT.message()),
        };
        Some((draft.id.clone(), title))
    }

    /// Deletes the draft of the open popover's entry `key`, which the
    /// person was asked about and agreed to ([`Confirmation`]): the entry
    /// forgotten, its file from the history too, and its draft ended. An
    /// entry that holds no draft is left as it is, and so is a draft opened
    /// meanwhile, whose page holds it.
    pub fn delete_draft(&self, key: &str, confirmation: Confirmation) {
        let Some((id, _)) = self.draft_of(key) else {
            return;
        };
        // Opened meanwhile, from another window: its page holds it now.
        if self
            .documents()
            .iter()
            .any(|document| document.draft_id() == id.as_str())
        {
            return;
        }
        let uri = Uri::from_str(key).ok();
        if let Some(state) = self.imp().held.borrow_mut().state_mut() {
            state.forget(uri.as_ref(), Some(&id));
        }
        glib::spawn_future_local(crate::drafts::ended(
            self.drafts(),
            id.as_str().to_owned(),
            Ending::Confirmed(confirmation),
        ));
        self.refresh_recents();
        self.queue_write();
    }

    /// The languages the language dialog offers first: those of the open
    /// documents and of the history, the most used first.
    #[must_use]
    pub fn frequent_languages(&self) -> Vec<String> {
        let open: Vec<String> = self
            .documents()
            .iter()
            .filter_map(|document| {
                document
                    .language()
                    .map(|language| language.id().to_string())
            })
            .collect();
        let held = self.imp().held.borrow();
        let remembered = held
            .state()
            .into_iter()
            .flat_map(|state| state.history.iter())
            .filter_map(|recent| match &recent.language {
                Some(Language::Id(id)) => Some(id.as_str()),
                _ => None,
            });
        model::frequent_languages(open.iter().map(String::as_str).chain(remembered))
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    /// A person chose a document's language: the session keeps it.
    pub fn language_chosen(&self) {
        self.queue_write();
    }

    /// Clears the history of recent documents; drafts stay.
    pub fn clear_history(&self) {
        if let Some(state) = self.imp().held.borrow_mut().state_mut() {
            state.history.clear();
        }
        self.refresh_recents();
        self.queue_write();
    }

    /// Fills the open popover's list from the session's drafts and history,
    /// without the documents that are open.
    fn refresh_recents(&self) {
        let imp = self.imp();
        let documents = self.documents();
        let open_uris: Vec<Uri> = documents
            .iter()
            .filter_map(Document::file)
            .filter_map(|file| Uri::from_str(&file.uri()).ok())
            .collect();
        let open_drafts: Vec<DraftId> = documents
            .iter()
            .filter_map(|document| DraftId::from_str(&document.draft_id()).ok())
            .collect();
        let uris: Vec<&Uri> = open_uris.iter().collect();
        let drafts: Vec<&DraftId> = open_drafts.iter().collect();
        let held = imp.held.borrow();
        let items: Vec<Recent> = held
            .state()
            .map_or_else(Vec::new, |state| state.items(&uris, &drafts))
            .into_iter()
            .map(|item| recent_of(&item))
            .collect();
        let can_clear = held
            .state()
            .is_some_and(|state| state.can_clear_history(&uris, &drafts));
        drop(held);
        imp.recents.splice(0, imp.recents.n_items(), &items);
        if imp.can_clear_history.replace(can_clear) != can_clear {
            self.notify_can_clear_history();
        }
    }

    /// Writes the session file a moment from now; not after the shutdown
    /// write was asked, until a window opens again.
    fn queue_write(&self) {
        let imp = self.imp();
        if !self.kept()
            || !imp.started.get()
            || imp.ended.get()
            || imp.write_timeout.borrow().is_some()
        {
            return;
        }
        let weak = self.downgrade();
        imp.write_timeout
            .replace(Some(glib::timeout_add_local_once(WRITE_PAUSE, move || {
                if let Some(session) = weak.upgrade() {
                    session.imp().write_timeout.replace(None);
                    session.write_now(false, None);
                }
            })));
    }

    /// Cancels the pending write of the session file, if any.
    fn cancel_queued_write(&self) {
        if let Some(source) = self.imp().write_timeout.take() {
            source.remove();
        }
    }

    /// Writes the session file now, the program held until it is written,
    /// with `windows` where given, else the open ones as they are then; the
    /// `shutdown` write is the last, as at [`Self::quit`].
    fn write_now(&self, shutdown: bool, windows: Option<Vec<model::Window>>) {
        if !self.kept() {
            return;
        }
        if shutdown {
            self.imp().ended.set(true);
            self.cancel_queued_write();
        }
        let hold = self.application().map(|application| application.hold());
        let session = self.clone();
        glib::spawn_future_local(async move {
            if let Err(error) = session.write(shutdown, windows).await {
                crate::journal::session_not_written(
                    atomos_journal::Priority::Warning,
                    format_args!(
                        "the session could not be written: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
            }
            drop(hold);
        });
    }

    /// Writes the session file, one write at a time: a write asked while
    /// another runs waits for it, then writes the session as it is then, so
    /// that the one asked last is the one the file keeps; an autosave whose
    /// turn comes after the shutdown write was asked writes nothing. The
    /// file keeps `windows` where given, else the open ones as they are when
    /// its turn comes.
    async fn write(
        &self,
        shutdown: bool,
        windows: Option<Vec<model::Window>>,
    ) -> Result<(), Error> {
        let imp = self.imp();
        while imp.writing.replace(true) {
            glib::timeout_future(WRITE_TURN).await;
        }
        if !shutdown && imp.ended.get() {
            imp.writing.set(false);
            return Ok(());
        }
        let written = self.write_once(shutdown, windows).await;
        imp.writing.set(false);
        written
    }

    /// One write of the session file: `windows`, else the windows as they
    /// are, and whether the program ends as it should. A refused file that
    /// could not be set aside is tried again first, and while it stays in
    /// its place it is not written over, and the session is not saved: the
    /// file is kept for the person, and its drafts with it, which the next
    /// start offers again. A session file not read yet is not written
    /// either: the windows go into this process's pending session beside it
    /// ([`Held::written`]). Once the session file is written, the pending
    /// sessions it now holds are deleted.
    async fn write_once(
        &self,
        shutdown: bool,
        windows: Option<Vec<model::Window>>,
    ) -> Result<(), Error> {
        let imp = self.imp();
        if imp.refused_in_place.get() {
            self.set_aside().await.map_err(Error::Refused)?;
            imp.refused_in_place.set(false);
        }
        let windows = windows.unwrap_or_else(|| self.kept_windows());
        let written = imp
            .held
            .borrow_mut()
            .written(windows, shutdown, self.remembers_recent_files())
            .map_err(Error::Model)?;
        let (name, json, session) = match written {
            Write::Nothing => return Ok(()),
            Write::Session(json) => (model::FILE_NAME.to_owned(), json, true),
            Write::Pending(json) => (self.pending_name().map_err(Error::Write)?, json, false),
        };
        crate::document::private_directory(&self.directory())
            .await
            .map_err(Error::Directory)?;
        let path = self.directory().join(&name);
        crate::worker::replaced_privately(path.clone(), json)
            .await
            .map_err(Error::Write)?;
        if session {
            for held in imp.pending_files.take() {
                let file = gio::File::for_path(&held);
                if let Err(error) = file.delete_future(glib::Priority::LOW).await {
                    say_pending(&format!(
                        "taken in, it could not be deleted; tried again at the next write: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ));
                    imp.pending_files.borrow_mut().push(held);
                }
            }
        } else if !imp.pending_files.borrow().contains(&path) {
            imp.pending_files.borrow_mut().push(path);
        }
        Ok(())
    }

    /// The name of this process's pending session, drawn once from the
    /// kernel's randomness (decision 0074; see [`model::pending_name`]).
    fn pending_name(&self) -> Result<String, std::io::Error> {
        let imp = self.imp();
        if let Some(name) = imp.pending.get() {
            return Ok(name.clone());
        }
        let mut random = [0; 8];
        atomos_syscall_process::random::fill(&mut random).map_err(std::io::Error::from)?;
        let name = model::pending_name(u64::from_le_bytes(random));
        Ok(imp.pending.get_or_init(|| name).clone())
    }

    /// What the session file keeps of the open windows, as they are now
    /// (see [`kept_window`]), and after them of each window being opened,
    /// as a window of its own (see [`model::kept_after`]): which open window it
    /// would join is not decided yet.
    fn kept_windows(&self) -> Vec<model::Window> {
        let imp = self.imp();
        let mut windows: Vec<model::Window> = imp
            .windows
            .borrow()
            .iter()
            .filter_map(|(window, _, _)| kept_window(window))
            .collect();
        // No window open since the last one closed: what it kept, which a
        // write of no window -- a quit's, the program held a moment by its
        // writes -- would lose.
        if imp.windows.borrow().is_empty()
            && let Some(closed) = imp.closed_last.borrow().as_ref()
        {
            windows.clone_from(closed);
        }
        for (_, opened) in imp.openings.borrow().iter() {
            let window = match opened {
                Opened::Restoring(kept) => kept.clone(),
                Opened::Files(files) => self.opening_window(files),
            };
            if let Some(window) = model::kept_after(&windows, window) {
                windows.push(window);
            }
        }
        windows
    }

    /// The window the session keeps of `files`, a command's being opened,
    /// in front: a page of each, as [`Self::open_file`] would open it --
    /// from the draft the session lists for it, else a new one, with the
    /// cursor and language its history remembers --, the last shown.
    fn opening_window(&self, files: &[gio::File]) -> model::Window {
        let held = self.imp().held.borrow();
        let mut pages: Vec<model::Page> = files
            .iter()
            .filter_map(|file| {
                let uri = Uri::from_str(&file.uri()).ok()?;
                let draft = DraftId::from_str(&glib::uuid_string_random()).ok()?;
                Some(held.opened_page(uri, draft))
            })
            .collect();
        if let Some(last) = pages.last_mut() {
            last.active = true;
        }
        model::Window {
            active: true,
            folder: None,
            pages,
        }
    }

    /// Whether the desktop's privacy settings let recent files be
    /// remembered; where their schema or its key is not installed, they do.
    fn remembers_recent_files(&self) -> bool {
        let (_, key) = PRIVACY;
        self.imp()
            .privacy
            .get()
            .and_then(Option::as_ref)
            .filter(|privacy| {
                privacy
                    .settings_schema()
                    .is_some_and(|schema| schema.has_key(key))
            })
            .is_none_or(|privacy| privacy.boolean(key))
    }
}

atomos_error::error! {
    /// Why the session file was not written.
    #[derive(Debug)]
    pub enum Error {
        /// The session file that was refused stays in its place: it could not
        /// be set aside.
        #[error("the refused session file stays in its place")]
        Refused(#[source] glib::Error),
        /// The session holds more than its file may.
        #[error("the session could not be written as JSON")]
        Model(#[source] model::Error),
        /// The directory could not be made.
        #[error("the session's directory could not be made")]
        Directory(#[source] glib::Error),
        /// The file could not be written.
        #[error("the session file could not be written")]
        Write(#[source] std::io::Error),
    }
}

impl Error {
    /// What the person reads of the failure under the alert's translated
    /// heading: why, in GIO's or the system's words, with every cause.
    #[must_use]
    pub fn told(&self) -> String {
        std::error::Error::source(self).map_or_else(String::new, atomos_error::said)
    }
}

/// What the session file keeps of `window`: its pages that have a file or
/// text, or that are being read -- a draft restored, or read again --
/// whose text is not in them yet.
fn kept_window(window: &WindowState) -> Option<model::Window> {
    let visible = window.visible_document();
    let pages: Vec<model::Page> = window
        .shown()
        .iter()
        .filter_map(|document| {
            if document.is_draft() && document.char_count() == 0 && !document.loading() {
                return None;
            }
            Some(model::Page {
                uri: document
                    .file()
                    .and_then(|file| Uri::from_str(&file.uri()).ok()),
                draft: DraftId::from_str(&document.draft_id()).ok()?,
                encoding: Encoding::from_str(&document.charset()).ok(),
                language: document.language_choice(),
                selection: document.kept_selection(),
                active: visible.as_ref() == Some(document),
            })
        })
        .collect();
    let folder = window
        .folder()
        .and_then(|folder| Uri::from_str(&folder.uri()).ok());
    if pages.is_empty() && folder.is_none() {
        return None;
    }
    Some(model::Window {
        active: window.active(),
        folder,
        pages,
    })
}

/// How a page of the session file is restored.
#[derive(Debug)]
enum Restorable {
    /// As a page.
    Page,
    /// As the folder its window's folder pane shows.
    Folder(gio::File),
    /// Not at all: it has nothing to show.
    Nothing,
}

/// The open popover's entry of `item`.
fn recent_of(item: &Item<'_>) -> Recent {
    let used = glib::DateTime::from_unix_local(item.age()).ok();
    match item {
        Item::Recent(recent) => {
            Recent::new(&gio::File::for_uri(recent.uri.as_str()), used.as_ref())
        }
        Item::Draft(draft) => {
            let recent = if let Some(uri) = &draft.uri {
                let recent = Recent::new(&gio::File::for_uri(uri.as_str()), used.as_ref());
                recent.set_draft_id(Some(draft.id.as_str()));
                recent
            } else {
                let title = draft.title.as_ref().map_or_else(
                    || crate::messages::translated(crate::messages::NEW_DOCUMENT.message()),
                    |title| title.as_str().to_owned(),
                );
                let recent = Recent::draft(draft.id.as_str(), &title);
                recent.set_used(used.as_ref());
                recent
            };
            recent.set_is_modified(true);
            recent
        }
    }
}

/// The names of `directory`'s children, asked without blocking; none where
/// it cannot be listed.
async fn children(directory: &gio::File) -> Vec<String> {
    let Ok(children) = directory
        .enumerate_children_future(
            "standard::name",
            gio::FileQueryInfoFlags::NOFOLLOW_SYMLINKS,
            glib::Priority::LOW,
        )
        .await
    else {
        return Vec::new();
    };
    let mut names = Vec::new();
    loop {
        match children.next_files_future(64, glib::Priority::LOW).await {
            Ok(infos) if !infos.is_empty() => {
                names.extend(
                    infos
                        .iter()
                        .map(|info| info.name().to_string_lossy().into_owned()),
                );
            }
            _ => break,
        }
    }
    names
}

/// Lists the drafts of `held` in `state`, untitled, each at when it was
/// last changed, as its row in the list says: drafts the session file does
/// not name -- it was refused, or a draft's ending was cut short -- each
/// offered in the open popover rather than deleted. Past the most drafts a
/// session lists, the rest are not listed: they stay in the store for this
/// run, and the journal says how many.
fn adopt_drafts(state: &mut State, held: &[(String, SystemTime)]) {
    let mut unlisted = 0_usize;
    for (id, changed) in held
        .iter()
        .filter_map(|(name, changed)| Some((DraftId::from_str(name).ok()?, changed)))
    {
        let listed = state.drafts.stash(Draft {
            id,
            title: None,
            uri: None,
            stamp: None,
            stashed: seconds_since_the_epoch(*changed),
            remnant: false,
            codes: false,
        });
        if listed.is_err() {
            unlisted += 1;
        }
    }
    if unlisted > 0 {
        crate::journal::draft_not_listed(format_args!(
            "{unlisted} drafts no session names are not offered: {}",
            atomos_desktop_kit::journal::said(&model::Full)
        ));
    }
}

/// Says to the journal that a pending session, or part of it, was not
/// taken into the session read, and `why`: never its name, which the
/// journal's entries leave out (C-JOURNAL-3).
fn say_pending(why: &str) {
    atomos_journal::say(
        atomos_journal::Priority::Warning,
        &TEXT_EDITOR_PENDING_NOT_TAKEN,
        format_args!("a pending session was not taken in whole: {why}"),
    );
}

/// What `file` is, a link to one followed, asked without blocking: none
/// where it does not exist, or cannot be asked.
async fn kind(file: &gio::File) -> Option<gio::FileType> {
    file.query_info_future(
        gio::FILE_ATTRIBUTE_STANDARD_TYPE,
        gio::FileQueryInfoFlags::NONE,
        glib::Priority::DEFAULT,
    )
    .await
    .ok()
    .map(|info| info.file_type())
}

/// Deletes `document`'s draft -- which the session, told, takes off its
/// list -- where the document has nothing to draft as it goes: its text is its file's --
/// undone back to it, say, within the auto-save delay -- or, without a
/// file, empty; read whole, and not being read. A draft left would be
/// read in place of the file at its next opening, as changes restored
/// (upstream deleted it as its autosave came, which a page closed, or
/// the program quit, first never saw).
fn discard_stale_draft(document: &Document) {
    if !document.loading()
        && !document.read_failed()
        && !document.draft_due()
        && (document.file().is_some() || document.char_count() == 0)
    {
        document.discard_draft(Ending::Superseded(document.newer()));
    }
}

/// The desktop's privacy settings, their schema asked of `source` first
/// (R8.2). A schema not installed is said to `journal`, and a desktop
/// without it lets recent files be remembered, as upstream.
fn privacy_settings(
    source: Option<&gio::SettingsSchemaSource>,
    journal: &mut dyn atomos_journal::Journal,
) -> Option<gio::Settings> {
    let opened = match source {
        Some(source) => atomos_desktop_kit::settings::open_from(source, PRIVACY.0),
        None => Err(atomos_desktop_kit::settings::Error::NoSource),
    };
    match opened {
        Ok(privacy) => Some(privacy),
        Err(error) => {
            journal.say(
                atomos_journal::Priority::Warning,
                &TEXT_EDITOR_PRIVACY_SETTINGS_UNREAD,
                format_args!(
                    "the desktop's privacy settings could not be opened: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
            None
        }
    }
}

/// Now, in seconds since the Unix epoch.
fn now() -> i64 {
    glib::real_time() / 1_000_000
}

/// `at` in whole seconds since the Unix epoch, as the session writes a
/// time; nought for a time before it.
fn seconds_since_the_epoch(at: SystemTime) -> i64 {
    at.duration_since(std::time::UNIX_EPOCH).map_or(0, |since| {
        i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
    })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::path::{Path, PathBuf};
    use std::rc::Rc;
    use std::str::FromStr as _;
    use std::sync::{Mutex, PoisonError};

    use atomos_desktop_testkit::wait;
    use atomos_drafts::{Content, Store, Version};
    use atomos_journal::message::text_editor::TEXT_EDITOR_PRIVACY_SETTINGS_UNREAD;
    use atomos_journal::{Priority, Recording};
    use atomos_text_editor_model::session::{
        Draft, DraftId, Language, LanguageId, Selection, State, Title, Uri,
    };
    use gio::prelude::*;
    use glib::subclass::prelude::*;

    use super::{
        Held, REFUSED_FILE_NAME, Session, Unkept, WRITE_TURN, WindowState, model, privacy_settings,
    };
    use crate::recent::Recent;

    /// A page's draft the session file names.
    const PAGE_DRAFT: &str = "22222222-2222-4222-8222-222222222222";
    /// A draft the session lists for the open popover.
    const LISTED_DRAFT: &str = "33333333-3333-4333-8333-333333333333";
    /// A draft no page and no list names, which the session offers.
    const UNUSED_DRAFT: &str = "44444444-4444-4444-8444-444444444444";
    /// The draft of the page of a window not in front.
    const OTHER_DRAFT: &str = "77777777-7777-4777-8777-777777777777";

    /// The tests that run on the default main context take it one at a
    /// time: the session's timers are the default context's
    /// (`glib::timeout_add_local`), which one thread at a time may own.
    static DEFAULT_CONTEXT: Mutex<()> = Mutex::new(());

    /// The preferences, in memory, of the schema the window tests compile.
    fn settings() -> gio::Settings {
        let source = gio::SettingsSchemaSource::from_directory(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/settings"),
            None,
            true,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let schema = source
            .lookup(crate::settings::SCHEMA.word(), false)
            .unwrap_or_else(|| panic!("the fixture has no schema"));
        gio::Settings::new_full(&schema, Some(&gio::memory_settings_backend_new()), None)
    }

    /// Runs `test` with the default main context owned by its thread, which
    /// no other test of these owns meanwhile: the test kit's waits turn it.
    fn on_default_context(test: impl FnOnce()) {
        let _turn = DEFAULT_CONTEXT
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let context = glib::MainContext::default();
        let _owned = context
            .acquire()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        test();
    }

    /// The windows `session` restores, its restoration awaited, each with
    /// the opening that keeps it until it is restored.
    #[track_caller]
    fn restoring(session: &Session) -> Vec<(model::Window, super::Opening)> {
        let session = session.clone();
        wait::completed(
            "the restoration",
            async move { session.restoration().await },
        )
    }

    /// The windows `session` restores, its restoration awaited, each
    /// restored at once.
    #[track_caller]
    fn restored(session: &Session) -> Vec<model::Window> {
        restoring(session)
            .into_iter()
            .map(|(window, _)| window)
            .collect()
    }

    /// The session file `session` writes now, as the program runs.
    #[track_caller]
    fn written_now(session: &Session) -> State {
        let writing = session.clone();
        let written = wait::completed("the write", async move { writing.write(false, None).await });
        assert!(written.is_ok(), "the session was not written: {written:?}");
        let directory = session.directory();
        read_state(&directory).unwrap_or_else(|| panic!("no session written"))
    }

    /// `session` ended for the test: kept no longer, its pending write
    /// cancelled and the one running ended, so that no timer or task of it
    /// is left on the default context for another test's thread.
    #[track_caller]
    fn finished(session: &Session) {
        session.set_kept(false);
        session.cancel_queued_write();
        wait::until("the write running", || !session.imp().writing.get());
    }

    /// A session of its own under `directory`, kept, restoring its pages
    /// where `restore_pages`.
    fn kept_session(directory: &Path, restore_pages: bool) -> Session {
        let session = Session::new(&settings(), directory, &store(directory));
        session.set_kept(true);
        session.set_restore_pages(restore_pages);
        session
    }

    /// A scratch directory of the test's own.
    fn scratch() -> tempfile::TempDir {
        tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The directory of the store of unsaved work of a session kept under
    /// `directory`.
    fn store(directory: &Path) -> PathBuf {
        directory.join("drafts")
    }

    /// `text` written as the draft `name` in the store in `drafts`.
    fn drafted(drafts: &Path, name: &str, text: &[u8]) {
        let draft: atomos_drafts::DraftName = name
            .parse()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let label: atomos_drafts::Label = crate::drafts::TEXT
            .parse()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        Store::in_directory(drafts.to_owned())
            .write(&draft, &Version::new().with(label, Content::New(text)))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// Whether the store in `drafts` holds the draft `name`.
    fn holds(drafts: &Path, name: &str) -> bool {
        let draft: atomos_drafts::DraftName = name
            .parse()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        Store::in_directory(drafts.to_owned())
            .holds(&draft)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Writes `contents` to the file `name` of `directory`, which is made
    /// first.
    fn written(directory: &Path, name: &str, contents: &[u8]) {
        std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700)
            .create(directory)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(directory.join(name), contents)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// Writes `state` as the session file under `directory`.
    fn write_state(directory: &Path, state: &State) {
        let json = state
            .json()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        written(directory, model::FILE_NAME, &json);
    }

    /// The session file under `directory`, where it is there and read.
    fn read_state(directory: &Path) -> Option<State> {
        std::fs::read(directory.join(model::FILE_NAME))
            .ok()
            .and_then(|bytes| model::read(&bytes).ok())
    }

    /// The draft identifier `word`.
    fn draft(word: &str) -> DraftId {
        DraftId::from_str(word).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The address `word`.
    fn uri(word: &str) -> Uri {
        Uri::from_str(word).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// A window of a session file, in front where `active`, of one page
    /// without a file for each draft of `drafts`.
    fn kept_window(active: bool, drafts: &[&str]) -> model::Window {
        model::Window {
            active,
            folder: None,
            pages: drafts
                .iter()
                .map(|id| model::Page {
                    uri: None,
                    draft: draft(id),
                    encoding: None,
                    language: None,
                    selection: Selection::default(),
                    active: true,
                })
                .collect(),
        }
    }

    /// Records in `session`'s history, which is read, a visit of `file` at
    /// `at`.
    fn visit(session: &Session, file: &Uri, at: i64) {
        let mut held = session.imp().held.borrow_mut();
        let Some(state) = held.state_mut() else {
            panic!("the session is not read");
        };
        state.history.visit(file, at);
    }

    /// `session` as read from a file that is not there: an empty session.
    fn read_empty(session: &Session) {
        session.imp().held.replace(Held::Read(State::default()));
    }

    /// The open popover's entries of `session`.
    fn listed(session: &Session) -> Vec<Recent> {
        let recents = session.recents();
        (0..recents.n_items())
            .filter_map(|index| recents.item(index).and_downcast::<Recent>())
            .collect()
    }

    /// A value whose drop sets its flag: the work of a timer, dropped once
    /// no timer holds it.
    struct Dropped(Rc<Cell<bool>>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    /// Verifies: R22.13. Technique: boundary. Oracle: GLib's main context,
    /// which says the moment a timer runs at, on the clock it reads.
    ///
    /// The session arms a draft's timer (`arm_draft`, which `queue_draft`
    /// arms at every edit by) on GLib's precise timer, due the delay after
    /// the edit to the microsecond GLib counts in -- the whole-second
    /// timer's moment would be a whole second of GLib's own -- and a second
    /// edit moves it not: the one timer the session holds for the draft is
    /// still due the delay after the first, whose work it holds, and the
    /// second's work is dropped unrun as soon as it is handed over; removing
    /// the timer drops the first's.
    #[test]
    fn a_draft_s_timer_is_due_the_delay_after_the_first_edit_to_the_microsecond() {
        let scratch = scratch();
        on_default_context(|| {
            let session = kept_session(scratch.path(), false);
            let delay = crate::settings::auto_save_delay(&settings());
            let delay_micros = i64::try_from(delay.as_micros())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let first = Rc::new(Cell::new(false));
            let second = Rc::new(Cell::new(false));
            let before = glib::monotonic_time();
            let held = Dropped(first.clone());
            session.arm_draft(PAGE_DRAFT.to_owned(), move || drop(held));
            let after = glib::monotonic_time();
            let held = Dropped(second.clone());
            session.arm_draft(PAGE_DRAFT.to_owned(), move || drop(held));
            assert!(second.get(), "a second edit's work is held by a timer");
            assert!(!first.get(), "the first edit's work is held by no timer");
            let source = session
                .imp()
                .draft_timeouts
                .borrow_mut()
                .remove(PAGE_DRAFT)
                .and_then(|mut keeping| keeping.take())
                .unwrap_or_else(|| panic!("the edit armed no draft timer"));
            assert!(session.imp().draft_timeouts.borrow().is_empty());
            let due = glib::MainContext::default()
                .find_source_by_id(&source)
                .map_or_else(
                    || panic!("the timer is not on the default context"),
                    |armed| armed.ready_time(),
                );
            assert!(
                due >= before.saturating_add(delay_micros)
                    && due <= after.saturating_add(delay_micros),
                "due at {due}, not {delay_micros} microseconds after the first edit, made \
                 between {before} and {after}"
            );
            source.remove();
            assert!(first.get(), "the timer removed still holds its work");
            finished(&session);
        });
    }

    /// A write of the session file asked while another runs waits for it,
    /// and then writes the session as it is then: the file is not touched
    /// while the other write runs. An autosave whose turn comes after the
    /// shutdown write was asked writes nothing over it.
    #[test]
    fn a_write_waits_for_the_one_running() {
        let scratch = scratch();
        let file = scratch.path().join(model::FILE_NAME);
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                context.block_on(async {
                    let session = Session::new(&settings(), scratch.path(), &store(scratch.path()));
                    session.set_kept(true);
                    read_empty(&session);
                    // Another write runs.
                    session.imp().writing.set(true);
                    let waiting = glib::spawn_future_local({
                        let session = session.clone();
                        async move { session.write(true, None).await }
                    });
                    glib::timeout_future(WRITE_TURN * 10).await;
                    assert!(!file.exists(), "the write did not wait for the one running");
                    session.imp().writing.set(false);
                    waiting
                        .await
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                    let written = std::fs::read(&file)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                    let state = model::read(&written)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                    assert!(state.shutdown, "the later write is the one kept");
                    assert!(!session.imp().writing.get(), "the write gave its turn back");
                    session.imp().writing.set(true);
                    let late = glib::spawn_future_local({
                        let session = session.clone();
                        async move { session.write(false, None).await }
                    });
                    glib::timeout_future(WRITE_TURN * 10).await;
                    session.imp().ended.set(true);
                    session.imp().writing.set(false);
                    assert!(matches!(late.await, Ok(Ok(()))), "the late autosave failed");
                    let kept = std::fs::read(&file)
                        .ok()
                        .and_then(|bytes| model::read(&bytes).ok());
                    assert!(
                        kept.is_some_and(|state| state.shutdown),
                        "an autosave wrote over the shutdown write"
                    );
                    assert!(
                        !session.imp().writing.get(),
                        "the skipped write kept its turn"
                    );
                });
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// The session file decides, without a window, the windows to restore
    /// -- those with pages, the one in front last -- and the drafts
    /// offered: every draft is kept, one no page and no list names offered
    /// untitled, and a file of no draft's name is left. Once the session
    /// begins, the open popover lists the drafts and the history, which may
    /// then be cleared.
    #[test]
    fn the_session_file_decides_the_windows_restored_and_the_drafts_kept() {
        let scratch = scratch();
        let drafts = store(scratch.path());
        for name in [PAGE_DRAFT, OTHER_DRAFT, LISTED_DRAFT, UNUSED_DRAFT] {
            drafted(&drafts, name, b"text\n");
        }
        written(&drafts, "stray", b"text\n");
        let mut state = State {
            shutdown: true,
            ..State::default()
        };
        state.windows = vec![
            kept_window(true, &[PAGE_DRAFT]),
            kept_window(false, &[]),
            kept_window(false, &[OTHER_DRAFT]),
        ];
        state
            .drafts
            .stash(Draft {
                id: draft(LISTED_DRAFT),
                title: Title::from_str("Listed").ok(),
                uri: None,
                stamp: None,
                stashed: 100,
                remnant: false,
                codes: false,
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        state.history.visit(&uri("file:///seen.txt"), 200);
        write_state(scratch.path(), &state);
        on_default_context(|| {
            let session = kept_session(scratch.path(), true);
            let restored = restored(&session);
            let firsts: Vec<&str> = restored
                .iter()
                .map(|window| window.pages[0].draft.as_str())
                .collect();
            assert_eq!(firsts, [OTHER_DRAFT, PAGE_DRAFT], "the windows restored");
            for name in [PAGE_DRAFT, OTHER_DRAFT, LISTED_DRAFT, UNUSED_DRAFT] {
                assert!(holds(&drafts, name), "{name} was deleted");
            }
            assert!(
                drafts.join("stray").exists(),
                "a file of no draft was deleted"
            );
            assert!(!session.started());
            assert_eq!(
                listed(&session),
                Vec::<Recent>::new(),
                "listed before the start"
            );
            let notified = Rc::new(Cell::new(0_u32));
            session.connect_can_clear_history_notify({
                let notified = notified.clone();
                move |_| notified.set(notified.get() + 1)
            });
            session.begin();
            assert!(session.started());
            let entries = listed(&session);
            assert_eq!(entries.len(), 3, "{entries:?}");
            assert!(entries.iter().any(|entry| {
                entry.draft_id().as_deref() == Some(UNUSED_DRAFT)
                    && entry.title()
                        == crate::messages::translated(crate::messages::NEW_DOCUMENT.message())
            }));
            assert!(entries.iter().any(|entry| {
                entry.draft_id().as_deref() == Some(LISTED_DRAFT)
                    && entry.title() == "Listed"
                    && entry.is_modified()
            }));
            assert!(entries.iter().any(|entry| {
                entry
                    .file()
                    .is_some_and(|file| file.uri() == "file:///seen.txt")
            }));
            assert!(session.can_clear_history());
            assert_eq!(notified.get(), 1, "can-clear-history notified once");
            session.clear_history();
            assert!(!session.can_clear_history());
            assert_eq!(notified.get(), 2, "can-clear-history notified again");
            finished(&session);
        });
    }

    /// A session file that cannot be read is set aside, replacing one
    /// refused before, and restores no window; every draft beside it is
    /// kept and offered in the open popover, untitled.
    #[test]
    fn a_refused_session_file_is_set_aside_and_its_drafts_offered() {
        let scratch = scratch();
        let drafts = store(scratch.path());
        drafted(&drafts, LISTED_DRAFT, b"orphan\n");
        written(&drafts, "stray", b"stray\n");
        written(scratch.path(), REFUSED_FILE_NAME, b"refused before\n");
        written(scratch.path(), model::FILE_NAME, b"{ broken");
        on_default_context(|| {
            let session = kept_session(scratch.path(), true);
            assert_eq!(
                restored(&session),
                Vec::<model::Window>::new(),
                "a window restored"
            );
            assert_eq!(
                std::fs::read(scratch.path().join(REFUSED_FILE_NAME)).ok(),
                Some(b"{ broken".to_vec()),
                "the refused file is not set aside"
            );
            assert!(!scratch.path().join(model::FILE_NAME).exists());
            assert!(holds(&drafts, LISTED_DRAFT) && drafts.join("stray").exists());
            session.begin();
            let entries = listed(&session);
            let [orphan] = entries.as_slice() else {
                panic!("{} entries are offered", entries.len());
            };
            assert_eq!(orphan.draft_id().as_deref(), Some(LISTED_DRAFT));
            assert_eq!(
                orphan.title(),
                crate::messages::translated(crate::messages::NEW_DOCUMENT.message())
            );
            finished(&session);
        });
    }

    /// A session this process does not keep reads no file, restores no
    /// window, lists nothing of the file and queues no write; it keeps
    /// the history of its own run, which the open popover lists.
    #[test]
    fn a_session_not_kept_reads_restores_and_writes_nothing() {
        let scratch = scratch();
        let mut state = State {
            windows: vec![kept_window(true, &[PAGE_DRAFT])],
            ..State::default()
        };
        state.history.visit(&uri("file:///seen.txt"), 200);
        write_state(scratch.path(), &state);
        let before = std::fs::read(scratch.path().join(model::FILE_NAME)).ok();
        on_default_context(|| {
            let session = Session::new(&settings(), scratch.path(), &store(scratch.path()));
            session.set_restore_pages(true);
            assert_eq!(
                restored(&session),
                Vec::<model::Window>::new(),
                "a window restored"
            );
            session.begin();
            assert_eq!(listed(&session), Vec::<Recent>::new());
            visit(&session, &uri("file:///this-run.txt"), 300);
            session.refresh_recents();
            assert_eq!(listed(&session).len(), 1, "the run's history is not kept");
            assert!(session.can_clear_history());
            session.clear_history();
            assert_eq!(listed(&session), Vec::<Recent>::new());
            assert!(
                session.imp().write_timeout.borrow().is_none(),
                "a write was queued"
            );
        });
        assert_eq!(
            std::fs::read(scratch.path().join(model::FILE_NAME)).ok(),
            before
        );
    }

    /// The last window closed writes the session as ended; a window opened
    /// again lets the session be written as it changes, and its closing
    /// writes the session as ended again.
    #[test]
    fn the_last_window_closed_ends_the_session_and_a_new_one_resumes_it() {
        let scratch = scratch();
        on_default_context(|| {
            let session = kept_session(scratch.path(), true);
            assert_eq!(restored(&session), Vec::<model::Window>::new());
            session.begin();
            let first = WindowState::new(&gio::ListStore::new::<glib::Object>());
            session.add_window(&first);
            session.window_closed(&first);
            wait::until("the session written as ended", || {
                read_state(scratch.path()).is_some_and(|state| state.shutdown)
            });
            session.clear_history();
            assert!(
                session.imp().write_timeout.borrow().is_none(),
                "a write was queued after the session ended"
            );
            let second = WindowState::new(&gio::ListStore::new::<glib::Object>());
            session.add_window(&second);
            session.clear_history();
            wait::until("the session written again", || {
                read_state(scratch.path()).is_some_and(|state| !state.shutdown)
            });
            session.window_closed(&second);
            wait::until("the session written as ended again", || {
                read_state(scratch.path()).is_some_and(|state| state.shutdown)
            });
            finished(&session);
        });
    }

    /// The session file the test of what is being opened starts from: a
    /// window in front of one page, `remembered` in the
    /// history with its cursor at `cursor` and plain text chosen, and a
    /// draft listed for `drafted`.
    fn state_of_opened(remembered: &Uri, cursor: model::Position, drafted: &Uri) -> State {
        let mut state = State {
            shutdown: true,
            ..State::default()
        };
        state.windows = vec![kept_window(true, &[PAGE_DRAFT])];
        state.history.visit(remembered, 100);
        state.history.remember_cursor(remembered, cursor);
        state
            .history
            .remember_language(remembered, Some(Language::Plain));
        let stashed = state.drafts.stash(Draft {
            id: draft(LISTED_DRAFT),
            title: None,
            uri: Some(drafted.clone()),
            stamp: None,
            stashed: 100,
            remnant: false,
            codes: false,
        });
        assert!(stashed.is_ok(), "{stashed:?}");
        state
    }

    /// What windows are being opened with is kept in each session file
    /// written until its opening is dropped, after the open windows, each
    /// as a window of its own: a window of the session file being restored,
    /// as the file had it; a command's files, each a page from the draft the
    /// session lists for it, else a new one, with the cursor and language
    /// its history remembers, the last shown. The window in front stays the
    /// one in front, and a file named twice is kept once.
    #[test]
    fn what_is_being_opened_is_kept_until_its_window_holds_it() {
        let scratch = scratch();
        let remembered = uri("file:///remembered.txt");
        let cursor = model::Position { line: 2, column: 3 };
        let drafted = uri("file:///drafted.txt");
        let state = state_of_opened(&remembered, cursor, &drafted);
        write_state(scratch.path(), &state);
        let fresh = uri("file:///fresh.txt");
        let file = |address: &Uri| gio::File::for_uri(address.as_str());
        on_default_context(|| {
            let session = kept_session(scratch.path(), true);
            let restoring = restoring(&session);
            assert_eq!(
                written_now(&session).windows,
                state.windows,
                "the window being restored is not kept"
            );
            let open = WindowState::new(&gio::ListStore::new::<glib::Object>());
            open.set_folder(Some(&gio::File::for_uri("file:///open")));
            open.set_active(true);
            session.add_window(&open);
            let command = session.opening(&[
                file(&remembered),
                file(&drafted),
                file(&drafted),
                file(&fresh),
            ]);
            let windows = written_now(&session).windows;
            assert_eq!(windows.len(), 3, "{windows:?}");
            let (open_kept, restored_kept, opened) = (&windows[0], &windows[1], &windows[2]);
            assert!(
                open_kept.active && open_kept.pages.is_empty(),
                "{windows:?}"
            );
            assert_eq!(restored_kept.pages, state.windows[0].pages);
            assert!(
                !restored_kept.active && !opened.active,
                "a second window in front: {windows:?}"
            );
            assert_eq!(opened.pages.len(), 3, "{opened:?}");
            let (first, second, third) = (&opened.pages[0], &opened.pages[1], &opened.pages[2]);
            assert_eq!(
                [&first.uri, &second.uri, &third.uri],
                [&Some(remembered), &Some(drafted), &Some(fresh)]
            );
            assert_eq!(
                first.selection,
                Selection {
                    insert: cursor,
                    bound: cursor
                }
            );
            assert_eq!(first.language, Some(Language::Plain));
            assert_eq!(second.draft, draft(LISTED_DRAFT));
            assert_eq!(third.selection, Selection::default());
            assert_eq!(third.language, None);
            assert!(
                first.draft != third.draft
                    && [first, third]
                        .iter()
                        .all(|page| ![PAGE_DRAFT, LISTED_DRAFT].contains(&page.draft.as_str())),
                "a draft of another page: {opened:?}"
            );
            assert_eq!(
                opened
                    .pages
                    .iter()
                    .map(|page| page.active)
                    .collect::<Vec<_>>(),
                [false, false, true]
            );
            let open_kept = open_kept.clone();
            drop(restoring);
            assert_eq!(
                written_now(&session).windows.len(),
                2,
                "the window restored is kept still"
            );
            drop(command);
            assert_eq!(
                written_now(&session).windows,
                [open_kept],
                "the files opened are kept still"
            );
            finished(&session);
        });
    }

    /// A command of no file -- standard input's alone -- keeps no window
    /// while it is opened; its opening, outliving its session, lets it go.
    #[test]
    fn an_opening_of_no_file_keeps_no_window_and_may_outlive_its_session() {
        let scratch = scratch();
        on_default_context(|| {
            let session = kept_session(scratch.path(), true);
            read_empty(&session);
            let nothing = session.opening(&[]);
            assert_eq!(
                written_now(&session).windows,
                Vec::<model::Window>::new(),
                "a command of no file is kept as a window"
            );
            finished(&session);
            let gone = session.downgrade();
            drop(session);
            assert!(gone.upgrade().is_none(), "the session outlived its holders");
            drop(nothing);
        });
    }

    /// A page without a draft whose file is a folder -- a command's, kept
    /// while it was being asked what it is -- is restored as the folder
    /// pane's folder, the last where several are, and as no document; a
    /// page whose file is gone restores nothing.
    #[test]
    fn a_page_whose_file_is_a_folder_is_restored_as_the_folder_pane_s() {
        let scratch = scratch();
        let [first, last] = ["first", "last"].map(|name| scratch.path().join(name));
        for folder in [&first, &last] {
            let made = std::fs::create_dir(folder);
            assert!(made.is_ok(), "{made:?}");
        }
        let page = |path: &Path, id: &str| model::Page {
            uri: Some(uri(&gio::File::for_path(path).uri())),
            draft: draft(id),
            encoding: None,
            language: None,
            selection: Selection::default(),
            active: false,
        };
        let kept = model::Window {
            active: true,
            folder: None,
            pages: vec![
                page(&first, PAGE_DRAFT),
                page(&scratch.path().join("gone.txt"), OTHER_DRAFT),
                page(&last, LISTED_DRAFT),
            ],
        };
        on_default_context(|| {
            let session = kept_session(&scratch.path().join("kept"), true);
            let restored = wait::completed("the documents restored", async move {
                session.restored_documents(&kept).await
            });
            assert!(restored.documents.is_empty() && restored.shown.is_none());
            assert!(
                restored
                    .folder
                    .is_some_and(|folder| folder.equal(&gio::File::for_path(&last))),
                "the last folder is not the folder pane's"
            );
        });
    }

    /// A window's documents changing refill the open popover; one leaving
    /// queues the session's write, as one joining does not. A window gone
    /// is followed no more.
    #[test]
    fn a_window_s_documents_refill_the_popover_and_one_leaving_is_written() {
        let scratch = scratch();
        on_default_context(|| {
            let session = kept_session(scratch.path(), true);
            assert_eq!(restored(&session), Vec::<model::Window>::new());
            session.begin();
            wait::until("the first write", || read_state(scratch.path()).is_some());
            let documents = gio::ListStore::new::<glib::Object>();
            let window = WindowState::new(&documents);
            session.add_window(&window);
            let seen = uri("file:///seen.txt");
            visit(&session, &seen, 300);
            documents.append(&glib::Object::new::<glib::Object>());
            assert_eq!(listed(&session).len(), 1, "the popover was not refilled");
            assert!(
                session.imp().write_timeout.borrow().is_none(),
                "a joining document queued a write"
            );
            documents.remove(0);
            assert!(
                session.imp().write_timeout.borrow().is_some(),
                "a leaving document queued no write"
            );
            wait::until("the history written", || {
                read_state(scratch.path()).is_some_and(|state| state.history.get(&seen).is_some())
            });
            session.remove_window(&window);
            session.remove_window(&window);
            visit(&session, &uri("file:///later.txt"), 400);
            documents.append(&glib::Object::new::<glib::Object>());
            assert_eq!(listed(&session).len(), 1, "a window gone is followed");
            finished(&session);
        });
    }

    /// The languages the language dialog offers first are, without an open
    /// document, the history's chosen ones, the most used first; plain text
    /// is none of them.
    #[test]
    fn the_history_s_languages_are_offered_the_most_used_first() {
        let scratch = scratch();
        let mut state = State {
            shutdown: true,
            ..State::default()
        };
        let language = |id: &str| {
            Some(Language::Id(LanguageId::from_str(id).unwrap_or_else(
                |error| panic!("{}", atomos_error::said(&error)),
            )))
        };
        for (name, chosen) in [
            ("file:///a.c", language("c")),
            ("file:///b.rs", language("rust")),
            ("file:///c.rs", language("rust")),
            ("file:///d.txt", Some(Language::Plain)),
        ] {
            state.history.visit(&uri(name), 100);
            state.history.remember_language(&uri(name), chosen);
        }
        write_state(scratch.path(), &state);
        on_default_context(|| {
            let session = kept_session(scratch.path(), false);
            assert_eq!(restored(&session), Vec::<model::Window>::new());
            assert_eq!(session.frequent_languages(), ["rust", "c"]);
            finished(&session);
        });
    }

    /// A session reads the settings it is given, not a second copy of the
    /// program's (R8.2); one joined to no application has nothing to quit,
    /// and writes nothing.
    #[test]
    fn a_session_reads_the_settings_it_is_given_and_alone_quits_nothing() {
        let scratch = scratch();
        let given = settings();
        let unjoined = Session::new(&given, scratch.path(), &store(scratch.path()));
        assert_eq!(unjoined.settings(), given);
        unjoined.set_kept(true);
        assert!(unjoined.quit().is_none(), "a session alone quits");
        assert!(!unjoined.imp().quitting.get());
        assert!(!scratch.path().join(model::FILE_NAME).exists());
    }

    /// The desktop's privacy settings are opened where their schema is
    /// installed, and are none, said to the journal, where it is not, or no
    /// schema is (R8.2).
    #[test]
    fn the_privacy_settings_are_none_where_their_schema_is_missing() {
        let fixture = gio::SettingsSchemaSource::from_directory(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/settings"),
            None,
            false,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut journal = Recording::default();
        assert_eq!(privacy_settings(Some(&fixture), &mut journal), None);
        assert_eq!(privacy_settings(None, &mut journal), None);
        assert_eq!(
            journal.said(),
            [TEXT_EDITOR_PRIVACY_SETTINGS_UNREAD.id; 2],
            "each said"
        );
        assert!(
            journal
                .entries
                .iter()
                .all(|entry| entry.priority == Priority::Warning)
        );
    }

    /// What a quit could not keep is told one failure after another, a
    /// blank line between two.
    #[test]
    fn what_a_quit_could_not_keep_is_told_failure_by_failure() {
        let unkept = Unkept(vec!["the draft".to_owned(), "the session".to_owned()]);
        assert_eq!(unkept.told(), "the draft\n\nthe session");
        assert_eq!(Unkept(Vec::new()).told(), "");
    }

    /// Verifies: a pending session taken in is deleted only once the
    /// session file holds it. Technique: error guessing -- the session's
    /// write refused (a folder in its file's place), then a pending session
    /// that cannot be deleted (a folder with a file in it). Oracle:
    /// specification -- after a failed write the pending session stays,
    /// and one that cannot be deleted is kept to try again.
    #[test]
    fn a_pending_session_taken_in_goes_only_once_the_session_holds_it() {
        let scratch = scratch();
        let kept = scratch.path().join("kept");
        let pending = kept.join(model::pending_name(1));
        written(&kept, &model::pending_name(1), b"pending");
        // A folder with a file in it, in the session file's place: no
        // session is written over it.
        let in_the_way = kept.join(model::FILE_NAME);
        written(&in_the_way, "inside", b"x");
        on_default_context(|| {
            let session = kept_session(&kept, true);
            read_empty(&session);
            session
                .imp()
                .pending_files
                .borrow_mut()
                .push(pending.clone());
            let writing = session.clone();
            let refused =
                wait::completed("the write", async move { writing.write(false, None).await });
            assert!(refused.is_err(), "the write was not refused");
            assert!(pending.exists(), "a pending session went before the write");
            assert_eq!(
                *session.imp().pending_files.borrow(),
                std::slice::from_ref(&pending)
            );
            std::fs::remove_dir_all(&in_the_way)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let _ = written_now(&session);
            assert!(!pending.exists(), "the pending session stays once held");
            assert_eq!(session.imp().pending_files.borrow().len(), 0);
            let stuck = kept.join(model::pending_name(2));
            written(&stuck, "inside", b"x");
            session.imp().pending_files.borrow_mut().push(stuck.clone());
            let _ = written_now(&session);
            assert_eq!(
                *session.imp().pending_files.borrow(),
                std::slice::from_ref(&stuck),
                "a pending session not deleted is not tried again"
            );
            finished(&session);
        });
    }

    /// Verifies: the session says when it has started. Technique: state
    /// transition. Oracle: specification -- not before the start, once at
    /// it.
    #[test]
    fn a_session_says_once_that_it_has_started() {
        let scratch = scratch();
        on_default_context(|| {
            let session = kept_session(scratch.path(), true);
            let told = std::rc::Rc::new(Cell::new(0));
            let counted = told.clone();
            session.connect_started_notify(move |_| counted.set(counted.get() + 1));
            assert!(!session.started());
            assert_eq!(restored(&session), Vec::<model::Window>::new());
            assert!(!session.started());
            session.begin();
            session.begin();
            assert!(session.started());
            assert_eq!(told.get(), 1);
            finished(&session);
        });
    }

    /// A session not read yet, written twice -- one window kept, then two
    /// -- writes one pending session of this process's, the second write
    /// over the first, noted once to be deleted; the session file is not
    /// touched. Oracle: specification -- what has not been read is never
    /// written over (the coordinator, 2026-12-30).
    #[test]
    fn an_unread_session_written_twice_keeps_one_pending_session() {
        let scratch = scratch();
        let kept = scratch.path().join("kept");
        on_default_context(|| {
            let session = kept_session(&kept, true);
            for windows in [
                vec![kept_window(true, &[PAGE_DRAFT])],
                vec![
                    kept_window(true, &[PAGE_DRAFT]),
                    kept_window(false, &[OTHER_DRAFT]),
                ],
            ] {
                let writing = session.clone();
                let written = wait::completed("the write", async move {
                    writing.write(true, Some(windows)).await
                });
                assert!(written.is_ok(), "{written:?}");
            }
            let names: Vec<String> = std::fs::read_dir(&kept)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
                .collect();
            let [name] = names.as_slice() else {
                panic!("not one pending session alone: {names:?}");
            };
            assert!(model::is_pending(name), "{name}");
            assert_eq!(
                *session.imp().pending_files.borrow(),
                [kept.join(name)],
                "the pending session is not noted once"
            );
            let pending = std::fs::read(kept.join(name))
                .map_err(|error| atomos_error::said(&error))
                .and_then(|bytes| {
                    model::read_pending(&bytes).map_err(|error| atomos_error::said(&error))
                })
                .unwrap_or_else(|why| panic!("{why}"));
            assert_eq!(pending.windows.len(), 2, "the second write is not kept");
            assert!(session.imp().held.borrow().state().is_none());
            finished(&session);
        });
    }

    /// The history cleared before the session is read clears nothing: the
    /// read brings the file's history, which nothing has written over.
    /// Oracle: specification -- what has not been read is never written
    /// over, nor forgotten before it is.
    #[test]
    fn a_history_cleared_before_the_read_is_the_file_s_still() {
        let scratch = scratch();
        let mut state = State::default();
        state.history.visit(&uri("file:///seen.txt"), 200);
        write_state(scratch.path(), &state);
        on_default_context(|| {
            let session = kept_session(scratch.path(), true);
            session.clear_history();
            assert!(
                session.imp().write_timeout.borrow().is_none(),
                "a write was queued"
            );
            assert_eq!(restored(&session), Vec::<model::Window>::new());
            assert!(
                session
                    .imp()
                    .held
                    .borrow()
                    .state()
                    .is_some_and(|read| read.history.get(&uri("file:///seen.txt")).is_some()),
                "the history was cleared before it was read"
            );
            finished(&session);
        });
    }
}
