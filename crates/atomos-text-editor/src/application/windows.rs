// SPDX-License-Identifier: GPL-3.0-or-later

//! The application's windows: the view's side of the session (the window
//! half of GNOME Text Editor 51.0's `EditorSession`,
//! `src/editor-session.c`).
//!
//! [`Windows`] makes the windows and their pages; the [`Session`] makes the
//! documents and decides what they open with. At the first launch it
//! restores the windows the session decided, each with the documents the
//! session restores for it. It opens files, the open popover's entries and
//! the pages closed last into a window: the page that shows one already is
//! raised instead, and an empty new document the window shows is replaced.
//! It gives each window a [`WindowState`], bound to the window, which the
//! session reads as it writes. It runs the quit: where the session is kept,
//! the session writes, and an alert says what it could not keep; else
//! every window closes, each asking about its unsaved documents, since no
//! draft of it would be found again.
//!
//! It is plain Rust (R6.1), held by the application's handlers and by each
//! of its windows.

use std::cell::{Cell, OnceCell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_kit::installed::Followed;
use atomos_desktop_kit::label;
use atomos_desktop_kit::media::{self, Types};
use atomos_shell_interface::file_actions::Catalogue;
use atomos_text_editor_model::session as model;

use crate::document::Document;
use crate::messages::{self, translated};
use crate::page::Page;
use crate::recent::Recent;
use crate::session::{Session, Unkept, WindowState};
use crate::window::Window;

/// How often a launch that waits for another's start looks whether it has
/// ended.
const START_TURN: Duration = Duration::from_millis(20);

/// The application's windows.
#[derive(Debug, Clone)]
pub struct Windows(Rc<Inner>);

/// What the windows share.
#[derive(Debug)]
struct Inner {
    /// The session of the windows' documents.
    session: Session,
    /// The windows, in the order they were opened, each with the state the
    /// session reads of it.
    windows: RefCell<Vec<(glib::WeakRef<Window>, WindowState)>>,
    /// Whether a launch restores the session's windows now.
    starting: Cell<bool>,
    /// Where the apps that offer actions on files are installed: the
    /// image's read-only `/usr`, or a test's directory.
    installed: PathBuf,
    /// The actions the installed apps offer on files (decision 0329), read
    /// from the first window's making on; the media types, read again each
    /// time the actions are, which say whether a file's type is one an
    /// action takes; and the follow of the table of the applications
    /// installed the actions are taken from.
    file_actions: OnceCell<(Catalogue, media::Followed, Followed)>,
}

/// What the journal is told of `refusal`, an app's declaration of actions
/// on files not taken.
fn refused_action(refusal: &atomos_shell_interface::file_actions::Error) -> String {
    format!(
        "a file action was refused: {}",
        atomos_desktop_kit::journal::said(refusal)
    )
}

/// Says each of `said` to the journal: a file action not offered, or the
/// media types that tell whom one is for, and why.
fn not_offered(said: impl Iterator<Item = String>) {
    for said in said {
        atomos_journal::desktop::file_action_not_offered(&mut atomos_journal::Process, said);
    }
}

impl Windows {
    /// The windows of `session`, none open yet, which offer the actions of
    /// the apps installed beneath `installed`.
    #[must_use]
    pub fn new(session: &Session, installed: &Path) -> Self {
        Self(Rc::new(Inner {
            session: session.clone(),
            windows: RefCell::default(),
            starting: Cell::new(false),
            installed: installed.to_path_buf(),
            file_actions: OnceCell::new(),
        }))
    }

    /// The actions the installed apps offer on files, each refusal said to
    /// the journal: read from the first call on, which a window's making
    /// is, so that its first menu finds them read.
    #[must_use]
    pub fn file_actions(&self) -> Catalogue {
        self.file_actions_read().0.clone()
    }

    /// The media types of the process's data directories, followed from
    /// the actions' first reading on ([`Windows::file_actions`]) and read
    /// again whenever their caches change, as GIO read them, each cache
    /// refused said to the journal: whether the file shown is of a type an
    /// action takes is theirs to say (atomos-mime's database).
    #[must_use]
    pub fn media_types(&self) -> Types {
        self.file_actions_read().1.types()
    }

    /// The actions, the follow of the media types and the follow of the
    /// table the actions are taken from, read from the first call on.
    fn file_actions_read(&self) -> &(Catalogue, media::Followed, Followed) {
        self.0.file_actions.get_or_init(|| {
            let catalogue = Catalogue::new(
                self.0.installed.clone(),
                atomos_desktop_kit::installed::locale(),
            );
            let typed =
                media::follow(|unread| not_offered(unread.iter().map(media::Refusal::said)));
            let renewed = catalogue.clone();
            let followed = atomos_desktop_kit::installed::follow(move |table, _| {
                let refused = renewed.renew(&table);
                not_offered(refused.iter().map(refused_action));
            });
            (catalogue, typed, followed)
        })
    }

    /// The session of the windows' documents.
    #[must_use]
    pub fn session(&self) -> Session {
        self.0.session.clone()
    }

    /// The open windows, in the order they were opened.
    #[must_use]
    pub fn list(&self) -> Vec<Window> {
        self.0
            .windows
            .borrow()
            .iter()
            .filter_map(|(window, _)| window.upgrade())
            .collect()
    }

    /// The window a file opens in when none is named: the active one, else
    /// the newest.
    fn current(&self) -> Option<Window> {
        self.0
            .session
            .application()
            .and_then(|application| application.active_window())
            .and_downcast::<Window>()
            .or_else(|| self.list().pop())
    }

    /// The program was activated without files: the session is restored at
    /// the first activation, and a window shown.
    pub fn activate(&self) {
        let windows = self.clone();
        // The launch is done when its handler returns, before its window
        // shows: the application is held until then, or a process with no
        // window yet would end at once, and busy, which GLib says on the bus
        // (`org.gtk.Application`'s `Busy`), so that a launcher -- and a
        // test -- hears when its window is there.
        let hold = self
            .0
            .session
            .application()
            .map(|application| (application.hold(), application.mark_busy()));
        glib::spawn_future_local(async move {
            windows.start().await;
            match windows.current() {
                Some(window) => window.present(),
                None => windows.new_window(),
            }
            drop(hold);
        });
    }

    /// A command line: its files opened -- a folder in the window's folder
    /// pane, the last folder named where it names several -- in a new
    /// window where asked, and
    /// standard input read into a new document; without either, a new
    /// window where asked (the desktop entry's New Window, upstream's
    /// `new-window` action), else an activation. The window shows before
    /// standard input is read, as upstream's, and is not held while it is
    /// read, which may take as long as the program writing it runs: closed
    /// meanwhile, it goes, its page with it; nor is the application held
    /// then, so that it ends with its last window.
    pub fn command(
        &self,
        files: &[gio::File],
        new_window: bool,
        standard_input: Option<gio::InputStream>,
    ) {
        if files.is_empty() && standard_input.is_none() && !new_window {
            self.activate();
            return;
        }
        let windows = self.clone();
        let files = files.to_vec();
        // The session keeps the files from the moment the command is taken
        // until each is a page, or the folder pane's: a quit, or the last
        // window's closing, while the start or the questions below are
        // awaited keeps them for the next start.
        let opening = self.0.session.opening(&files);
        // Held, and busy, until the window shows, as for an activation.
        let hold = self
            .0
            .session
            .application()
            .map(|application| (application.hold(), application.mark_busy()));
        glib::spawn_future_local(async move {
            windows.start().await;
            // What each file is, is asked before the window is chosen or
            // made, which then gets its pages at once: a window closed
            // while the questions wait is not chosen, and a new one is not
            // on the bus without them.
            let mut asked = Vec::with_capacity(files.len());
            for file in files {
                asked.push((is_folder(&file).await, file));
            }
            // Nor is the last window chosen while it goes, its session
            // written first: the files would go with it.
            let window = match (new_window, windows.current()) {
                (false, Some(window)) if !window.is_leaving() => window,
                _ => windows.empty_window(),
            };
            for (folder, file) in &asked {
                if *folder {
                    window.open_folder(file);
                } else {
                    windows.open(&window, file, None);
                }
            }
            // The window holds the files now.
            drop(opening);
            let reading = standard_input.map(|stream| windows.read_standard_input(&window, stream));
            if window.pages().is_empty() {
                windows.new_draft(&window);
            }
            window.present();
            drop(window);
            drop(hold);
            if let Some(reading) = reading {
                reading.await;
            }
        });
    }

    /// Files handed over by the desktop: opened, in a new window where the
    /// hint asks.
    pub fn open_files(&self, files: &[gio::File], new_window: bool) {
        self.command(files, new_window, None);
    }

    /// Reads the session and restores the windows it decides, once: a
    /// launch while another starts waits for it.
    async fn start(&self) {
        let session = &self.0.session;
        if session.is_started() {
            return;
        }
        if self.0.starting.replace(true) {
            while !session.is_started() {
                glib::timeout_future(START_TURN).await;
            }
            return;
        }
        for (kept, opening) in session.restoration().await {
            self.restore_window(&kept).await;
            // The window holds what the session kept of it meanwhile.
            drop(opening);
        }
        session.begin();
        self.0.starting.set(false);
    }

    /// Opens `kept`, a window of the session file, with the documents the
    /// session restores for it, the one it showed raised, and its folder --
    /// a page's that is a folder in its place, as the command that named it
    /// would have; a window left without documents gets a new one. Its size
    /// and place are the compositor's (decision 0361). The session keeps
    /// `kept` while its documents are found.
    async fn restore_window(&self, kept: &model::Window) {
        // Its documents are found before the window is made, which then
        // gets its pages at once (as a command's).
        let restored = self.0.session.restored_documents(kept).await;
        let window = self.empty_window();
        let folder = restored.folder.or_else(|| {
            kept.folder
                .as_ref()
                .map(|folder| gio::File::for_uri(folder.as_str()))
        });
        if let Some(folder) = &folder {
            window.open_folder(folder);
        }
        let mut raised = None;
        for document in &restored.documents {
            let page = self.add_page(&window, document, true);
            if restored.shown.as_ref() == Some(document) {
                raised = Some(page);
            }
        }
        if window.pages().is_empty() {
            self.new_draft(&window);
        }
        if let Some(page) = raised {
            window.raise(&page);
        }
        window.present();
    }

    /// A new window without pages, its state kept by the session while it
    /// is open (upstream's `_editor_session_create_window_no_draft`).
    #[must_use]
    pub fn empty_window(&self) -> Window {
        let window = Window::new(self);
        let state = state_of(&window);
        self.0.session.add_window(&state);
        // A window GTK disposes -- its last reference gone, which a window
        // destroyed and not closed may outlive -- goes with its state, which
        // holds the document it showed last. The handler holds the windows
        // as the window itself does, until it is disposed.
        let windows = self.clone();
        let gone = state.clone();
        window.connect_destroy(move |_| windows.forget(&gone));
        self.0
            .windows
            .borrow_mut()
            .push((window.downgrade(), state));
        window
    }

    /// The window of `state` went: neither the list nor the session keeps
    /// its state.
    fn forget(&self, state: &WindowState) {
        self.0
            .windows
            .borrow_mut()
            .retain(|(_, known)| known != state);
        self.0.session.remove_window(state);
    }

    /// A new window with a new document, shown.
    pub fn new_window(&self) {
        let window = self.empty_window();
        self.new_draft(&window);
        window.present();
    }

    /// A new, empty document in `window`, shown.
    pub fn new_draft(&self, window: &Window) {
        let document = self.0.session.new_document();
        let page = self.add_page(window, &document, false);
        window.raise(&page);
    }

    /// Makes `document`'s page in `window`, after the visible one, or at the
    /// end where `at_end`.
    fn add_page(&self, window: &Window, document: &Document, at_end: bool) -> Page {
        let page = Page::new(document, &self.0.session.settings());
        window.add_page(&page, at_end);
        page
    }

    /// Opens `file` in `window`, read in `encoding` where given: the page
    /// that shows it already is raised instead, its cursor placed where the
    /// command line asked; an empty new document the window shows is
    /// replaced.
    pub fn open(&self, window: &Window, file: &gio::File, encoding: Option<&str>) {
        let session = &self.0.session;
        if let Some((shown, page)) =
            self.showing(|document| document.file().is_some_and(|known| known.equal(file)))
        {
            // Asked or not, the page keeps its cursor otherwise.
            let _ = session.place_requested(&page.document(), file);
            shown.raise(&page);
            shown.present();
            return;
        }
        let replaced = window
            .visible_page()
            .filter(|page| is_blank(&page.document()));
        let document = session.open_file(file, encoding);
        let page = self.add_page(window, &document, false);
        window.raise(&page);
        if let Some(replaced) = replaced {
            let tab_view = window.tab_view();
            let tab = tab_view.page(&replaced);
            tab_view.close_page(&tab);
        }
    }

    /// The window and the page whose document is `wanted`, if any.
    fn showing(&self, wanted: impl Fn(&Document) -> bool) -> Option<(Window, Page)> {
        self.list().into_iter().find_map(|window| {
            window
                .pages()
                .into_iter()
                .find(|page| wanted(&page.document()))
                .map(|page| (window, page))
        })
    }

    /// Opens an entry of the open popover in `window`: a draft, raised
    /// where its page is open already, or a file.
    pub fn open_recent(&self, window: &Window, recent: &Recent) {
        let Some(id) = recent.draft_id() else {
            if let Some(file) = recent.file() {
                self.open(window, &file, None);
            }
            return;
        };
        if let Some((shown, page)) = self.showing(|document| document.draft_id() == id) {
            shown.raise(&page);
            shown.present();
            return;
        }
        let document = self.0.session.open_draft(&id, recent.file().as_ref());
        let page = self.add_page(window, &document, false);
        window.raise(&page);
    }

    /// Makes a new document of `window` for standard input, and returns
    /// its reading of `stream`, which holds the document and not the
    /// window; it waits for the stream without a loop of timeouts (upstream
    /// polled every 500 ms, #93).
    fn read_standard_input(
        &self,
        window: &Window,
        stream: gio::InputStream,
    ) -> impl Future<Output = ()> + use<> {
        let document = self.0.session.new_document();
        let page = self.add_page(window, &document, false);
        window.raise(&page);
        async move {
            if let Err(error) = document.load_stream(&stream).await {
                crate::journal::document_not_read(format_args!(
                    "standard input could not be read: {}",
                    atomos_desktop_kit::journal::said(&error)
                ));
            }
        }
    }

    /// Reopens in `window` the page closed last whose file is not open.
    pub fn reopen_closed(&self, window: &Window) {
        if let Some(file) = self.0.session.reopenable() {
            self.open(window, &file, None);
        }
    }

    /// `window` closes: it leaves the list, and the session reads its state
    /// for the last time.
    pub fn window_closed(&self, window: &Window) {
        let closed: Vec<WindowState> = {
            let mut windows = self.0.windows.borrow_mut();
            let closed = windows
                .iter()
                .filter(|(known, _)| known.upgrade().as_ref() == Some(window))
                .map(|(_, state)| state.clone())
                .collect();
            windows.retain(|(known, _)| known.upgrade().is_some_and(|known| known != *window));
            closed
        };
        for state in &closed {
            self.0.session.window_closed(state);
        }
    }

    /// Quits: where the session is kept, it writes every draft and itself,
    /// and the program ends, or stays where something could not be kept,
    /// which an alert says; else every window closes, each asking about its
    /// unsaved documents.
    pub fn quit(&self) {
        let session = self.session();
        if !session.kept() {
            for window in self.list() {
                window.close();
            }
            return;
        }
        let Some(quitting) = session.quit() else {
            return;
        };
        let windows = self.clone();
        glib::spawn_future_local(async move {
            if let Err(unkept) = quitting.await {
                windows.say_unkept(&unkept);
            }
        });
    }

    /// The last window closing, where the session is kept: what writes
    /// the session before it goes ([`Session::closing_last`]); none where
    /// `window` is not the last, or the session is not kept.
    #[must_use = "the closing writes nothing until it is awaited"]
    pub fn closing_last(
        &self,
        window: &Window,
    ) -> Option<impl std::future::Future<Output = Result<(), Unkept>> + use<>> {
        let state = self
            .0
            .windows
            .borrow()
            .iter()
            .find(|(known, _)| known.upgrade().as_ref() == Some(window))
            .map(|(_, state)| state.clone())?;
        self.0.session.closing_last(&state)
    }

    /// Says in an alert over the current window what a quit could not
    /// keep; without a window, the journal has said it alone.
    fn say_unkept(&self, unkept: &Unkept) {
        if let Some(window) = self.current() {
            self.say_unkept_over(&window, unkept);
        }
    }

    /// Says in an alert over `window` what a quit, or its closing, could
    /// not keep.
    pub fn say_unkept_over(&self, window: &Window, unkept: &Unkept) {
        let dialog = adw::AlertDialog::new(
            Some(&translated(messages::SESSION_UNSAVED)),
            Some(&unkept.told()),
        );
        label::add_responses(&dialog, &[("close", messages::CLOSE)], translated);
        dialog.present(Some(window));
    }
}

/// The state the session reads of `window`, bound to it: its tabs'
/// documents in their order, the one it shows, whether it is in front,
/// and the folder it shows.
fn state_of(window: &Window) -> WindowState {
    let documents = gtk::MapListModel::new(Some(window.tab_view().pages()), |tab| {
        document_of(tab).map_or_else(|| tab.clone(), Cast::upcast)
    });
    let state = WindowState::new(&documents);
    window
        .bind_property("is-active", &state, "active")
        .sync_create()
        .build();
    window
        .folder_pane()
        .bind_property("folder", &state, "folder")
        .sync_create()
        .build();
    window
        .bind_property("visible-page", &state, "visible-document")
        .transform_to(|_, page: Option<Page>| Some(page.map(|page| page.document()).to_value()))
        .sync_create()
        .build();
    state
}

/// The document of `tab`, a tab of a window's tab view.
fn document_of(tab: &glib::Object) -> Option<Document> {
    tab.downcast_ref::<adw::TabPage>()
        .and_then(|tab| tab.child().downcast::<Page>().ok())
        .map(|page| page.document())
}

/// Whether `file` is a folder, a link to one followed: what the command
/// line names is opened in the folder pane then, and as a document
/// otherwise -- where it cannot be asked too, so that the document says
/// why it could not be read.
async fn is_folder(file: &gio::File) -> bool {
    file.query_info_future(
        gio::FILE_ATTRIBUTE_STANDARD_TYPE,
        gio::FileQueryInfoFlags::NONE,
        glib::Priority::DEFAULT,
    )
    .await
    .is_ok_and(|info| info.file_type() == gio::FileType::Directory)
}

/// Whether `document` is an empty new document a file opening in its
/// window replaces.
fn is_blank(document: &Document) -> bool {
    document.is_draft() && !document.is_modified() && document.char_count() == 0 && !document.busy()
}
