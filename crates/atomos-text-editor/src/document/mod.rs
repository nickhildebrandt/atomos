// SPDX-License-Identifier: GPL-3.0-or-later

//! The document: the text of one tab, the file it is read from and saved
//! to, and its draft, the copy of unsaved text the program keeps so that no
//! text is lost when it quits (GNOME Text Editor 51.0's `EditorDocument`).
//!
//! A document is read from its draft where one exists, else from its file.
//! Its file is read through the document's own `GtkSourceFile`, so that
//! what GtkSourceView learnt of it -- its compression, its time of change --
//! is kept for the save (upstream read it through a fresh one and saved a
//! compressed file uncompressed, #21). A draft is written by the document
//! itself, not by GtkSourceView's saver, whose end marks the text unchanged
//! (upstream's drafts did not, #45); drafts are written one after another,
//! readable by their owner alone (#44), into a directory made without
//! blocking (#94).

mod imp;

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use atomos_text_editor_model::position::Position;
use atomos_text_editor_model::session::{
    Language as SessionLanguage, Position as SessionPosition, Selection,
};
use atomos_text_editor_model::{arguments::Target, title};
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use sourceview5::prelude::*;

use crate::messages::{self, translated};

/// A file of this size or more is large: its syntax and brackets are not
/// highlighted, for the program stays fluid (upstream's `IS_LARGE_FILE`).
pub const LARGE: u64 = 1024 * 1024;

/// The scheme of the location through which `GVfs` writes as the
/// administrator.
pub const ADMINISTRATOR: &str = "admin";

/// Where a stream read into a document comes from: standard input.
const STANDARD_INPUT: &str = "/dev/stdin";

/// The attributes read of a file before it is loaded.
const QUERIED: &str = "standard::size,standard::content-type,filesystem::readonly,etag::value";

/// How often a write of the draft asked while another runs looks whether
/// the other ended.
const DRAFT_TURN: std::time::Duration = std::time::Duration::from_millis(20);

glib::wrapper! {
    /// One document: a GtkSourceView buffer with its file and draft.
    pub struct Document(ObjectSubclass<imp::Document>)
        @extends sourceview5::Buffer, gtk::TextBuffer;
}

/// What a load found of the file it read.
#[derive(Debug, Clone, Default)]
pub struct Loaded {
    /// The file's size in bytes.
    pub size: u64,
    /// The file's content type, where its file system tells one.
    pub content_type: Option<String>,
}

impl Document {
    /// A new, empty document without a file, whose draft is written into
    /// `drafts`.
    #[must_use]
    pub fn new(drafts: &Path) -> Self {
        let document: Self = glib::Object::new();
        document.imp().drafts.replace(drafts.to_owned());
        document
    }

    /// A document of `file`, not read yet.
    #[must_use]
    pub fn for_file(drafts: &Path, file: &gio::File) -> Self {
        let document = Self::new(drafts);
        document.imp().source.set_location(Some(file));
        document
    }

    /// A document restored from the session: its draft `draft_id`, and the
    /// file it belongs to, if any.
    #[must_use]
    pub fn restored(drafts: &Path, draft_id: &str, file: Option<&gio::File>) -> Self {
        let document = Self::new(drafts);
        document.imp().draft_id.replace(draft_id.to_owned());
        document.imp().source.set_location(file);
        document
    }

    /// GtkSourceView's file of the document.
    #[must_use]
    pub fn source(&self) -> sourceview5::File {
        self.imp().source.clone()
    }

    /// Whether the document has no file yet.
    #[must_use]
    pub fn is_draft(&self) -> bool {
        self.file().is_none()
    }

    /// Whether the document's file is reached as the administrator.
    #[must_use]
    pub fn is_administrator(&self) -> bool {
        self.file()
            .is_some_and(|file| file.has_uri_scheme(ADMINISTRATOR))
    }

    /// The file the document's draft is written to.
    #[must_use]
    pub fn draft_file(&self) -> gio::File {
        gio::File::for_path(self.draft_path())
    }

    /// The path of the document's draft.
    fn draft_path(&self) -> PathBuf {
        self.imp()
            .drafts
            .borrow()
            .join(self.imp().draft_id.borrow().as_str())
    }

    /// The document's title: its file's name, else its first words, else
    /// "New Document".
    #[must_use]
    pub fn title(&self) -> String {
        if let Some(file) = self.file() {
            return display_name(&file);
        }
        let start = self.start_iter();
        let mut end = start;
        // The title reads no more than its most characters and the
        // separators between them; twice the most bounds the text read.
        end.forward_chars(i32::try_from(title::MOST * 2).unwrap_or(i32::MAX));
        let text = self.text(&start, &end, false);
        title::of_text(text.chars(), separator)
            .unwrap_or_else(|| translated(messages::NEW_DOCUMENT))
    }

    /// The name a save dialog suggests for the document: the name its
    /// language's metadata suggests, else its title with the suffix the
    /// metadata suggests, `.txt` without one (upstream's
    /// `_editor_document_suggest_filename`).
    #[must_use]
    pub fn suggested_name(&self) -> String {
        let (name, suffix) = self.language().map_or((None, None), |language| {
            (
                language.metadata("suggested-name"),
                language.metadata("suggested-suffix"),
            )
        });
        title::file_name(&self.title(), name.as_deref(), suffix.as_deref())
    }

    /// The error of the last load, if it failed.
    #[must_use]
    pub fn failure(&self) -> Option<glib::Error> {
        self.imp().failure.borrow().clone()
    }

    /// Whether the last load failed with the file read in part: what the
    /// document holds is not the file, so it is neither edited by a person,
    /// nor saved over the file, nor drafted (#862). A conversion fallback is
    /// no such failure: every character was read, those of no encoding as
    /// escapes, and the text stays editable with the info bar saying it, as
    /// upstream.
    #[must_use]
    pub fn is_partial(&self) -> bool {
        self.imp().failure.borrow().as_ref().is_some_and(|failure| {
            !failure.matches(sourceview5::FileLoaderError::ConversionFallback)
        })
    }

    /// Whether an edit now is a person's on a text read in part, which the
    /// document stops.
    fn is_locked(&self) -> bool {
        self.imp().user_action.get() && self.is_partial()
    }

    /// Why the last write of the draft failed, until one succeeds or the
    /// draft is discarded.
    #[must_use]
    pub fn draft_failure(&self) -> Option<glib::Error> {
        self.imp().draft_failure.borrow().clone()
    }

    /// Whether the text changed since its draft was last written.
    #[must_use]
    pub fn needs_draft(&self) -> bool {
        self.imp().needs_draft.get()
    }

    /// The encoding the document is saved in.
    #[must_use]
    pub fn encoding(&self) -> sourceview5::Encoding {
        sourceview5::Encoding::from_charset(&self.charset())
            .unwrap_or_else(sourceview5::Encoding::utf8)
    }

    /// The position of the cursor, counted from one.
    #[must_use]
    pub fn cursor(&self) -> Position {
        let iter = self.iter_at_mark(&self.get_insert());
        Position {
            line: u32::try_from(iter.line()).unwrap_or(0).saturating_add(1),
            column: Some(
                u32::try_from(iter.line_offset())
                    .unwrap_or(0)
                    .saturating_add(1),
            ),
        }
    }

    /// Moves the cursor to `target` without it counting as a person's jump:
    /// to a position, its column counted on screen as the position label
    /// shows it (tabs at the document's tab width), and its line's first
    /// character that is not a space where the column is not given
    /// (upstream's start-up placing); to the end.
    pub fn place_cursor_at(&self, target: Target) {
        let iter = match target {
            Target::End => self.end_iter(),
            Target::At(position) => {
                let line = i32::try_from(position.line_index()).unwrap_or(i32::MAX);
                let mut iter = self.iter_at_line(line).unwrap_or_else(|| self.end_iter());
                match position.column_index() {
                    Some(column) => self.forward_to_visual_column(&mut iter, column),
                    None => {
                        while !iter.ends_line() && iter.char().is_whitespace() {
                            if !iter.forward_char() {
                                break;
                            }
                        }
                    }
                }
                iter
            }
        };
        self.select_quietly(&iter, &iter);
    }

    /// Moves `iter`, at the start of its line, to the visual column `column`
    /// counted from zero, a tab reaching the next multiple of the tab width
    /// (as GtkSourceView's `gtk_source_view_get_visual_column` counts): a
    /// column within a tab is the tab's start, a column past the line its
    /// end (upstream moved by characters, #82).
    fn forward_to_visual_column(&self, iter: &mut gtk::TextIter, column: u32) {
        let width = self.tab_width().max(1);
        let mut at = 0_u32;
        while !iter.ends_line() {
            let next = if iter.char() == '\t' {
                (at / width).saturating_add(1).saturating_mul(width)
            } else {
                at.saturating_add(1)
            };
            if next > column || !iter.forward_char() {
                break;
            }
            at = next;
        }
    }

    /// Moves the cursor quietly to character `offset` of line `line`, both
    /// counted from zero, the nearest the text holds: where a reload leaves
    /// the cursor it had.
    fn restore_cursor(&self, line: i32, offset: i32) {
        let iter = self.nearest(line, offset);
        self.select_quietly(&iter, &iter);
    }

    /// The place nearest character `offset` of line `line`, both counted
    /// from zero: the line's end where the line is shorter, the text's end
    /// where the text has fewer lines (as GTK's
    /// `gtk_text_buffer_get_iter_at_line_offset`, which upstream's session
    /// restored with).
    fn nearest(&self, line: i32, offset: i32) -> gtk::TextIter {
        match self.iter_at_line(line) {
            Some(mut iter) => {
                if offset < iter.chars_in_line() {
                    iter.set_line_offset(offset);
                } else if !iter.ends_line() {
                    iter.forward_to_line_end();
                }
                iter
            }
            None => self.end_iter(),
        }
    }

    /// Where the cursor and the other end of the selection are, as the
    /// session keeps them: lines and characters counted from zero.
    #[must_use]
    pub fn kept_selection(&self) -> Selection {
        let at = |mark: &gtk::TextMark| {
            let iter = self.iter_at_mark(mark);
            SessionPosition {
                line: u32::try_from(iter.line()).unwrap_or(0),
                column: u32::try_from(iter.line_offset()).unwrap_or(0),
            }
        };
        Selection {
            insert: at(&self.get_insert()),
            bound: at(&self.selection_bound()),
        }
    }

    /// Selects `selection` without it counting as a person's jump, each end
    /// at the nearest place the text holds: where the session restores a
    /// page, or a file's cursor from its history.
    pub fn restore_selection(&self, selection: Selection) {
        let at = |position: SessionPosition| {
            self.nearest(
                i32::try_from(position.line).unwrap_or(i32::MAX),
                i32::try_from(position.column).unwrap_or(i32::MAX),
            )
        };
        self.select_quietly(&at(selection.insert), &at(selection.bound));
    }

    /// Selects from `insert` to `bound` without it counting as a person's
    /// jump: the selection a session restores.
    pub fn select_quietly(&self, insert: &gtk::TextIter, bound: &gtk::TextIter) {
        self.imp().quiet.set(true);
        self.select_range(insert, bound);
        self.imp().quiet.set(false);
    }

    /// Reads `stream`, standard input, into the document, its encoding and
    /// line ends detected as a file's are; the text is unsaved.
    ///
    /// # Errors
    ///
    /// The error of reading.
    pub async fn load_stream(&self, stream: &gio::InputStream) -> Result<(), glib::Error> {
        self.idle()?;
        self.mark_busy();
        self.set_loading(true);
        let source = sourceview5::File::new();
        // The loader reads the stream and ignores its location, but
        // GtkSourceView 5.16's `gtk_source_file_loader_load_finish` names its
        // profiler mark by the location's path, a critical where there is
        // none: the stream's origin is named, for that mark alone.
        let loader: sourceview5::FileLoader = glib::Object::builder()
            .property("buffer", self)
            .property("file", &source)
            .property("input-stream", stream)
            .property("location", gio::File::for_path(STANDARD_INPUT))
            .build();
        let result = self.loaded_by(&loader).await;
        if result.is_ok() {
            self.set_newline_type(loader.newline_type());
            self.set_charset(loader.encoding().charset().to_string());
            self.guess_language(None);
            self.set_highlight_syntax(self.language().is_some());
        }
        self.set_modified(self.char_count() > 0);
        // The text read is held nowhere else: it is due its draft.
        self.read_ended(self.char_count() > 0);
        self.unmark_busy();
        self.emit_by_name::<()>("title-changed", &[]);
        result
    }

    /// Sets the document's language as a person chose it: `None` is plain
    /// text, a choice of its own that no guess overrides.
    pub fn choose_language(&self, language: Option<&sourceview5::Language>) {
        self.imp().language_chosen.set(true);
        self.set_language(language);
        self.set_highlight_syntax(language.is_some());
    }

    /// Guesses the language again from the file's name and the text, where
    /// no person chose one.
    pub fn guess_language_again(&self) {
        if !self.imp().language_chosen.get() {
            self.guess_language(None);
            self.set_highlight_syntax(self.language().is_some());
        }
    }

    /// The language a person chose, for the session to remember: plain text
    /// or a language's identifier; `None` where none was chosen.
    #[must_use]
    pub fn language_choice(&self) -> Option<SessionLanguage> {
        if !self.imp().language_chosen.get() {
            return None;
        }
        Some(match self.language() {
            Some(language) => match language.id().parse() {
                Ok(id) => SessionLanguage::Id(id),
                Err(_) => return None,
            },
            None => SessionLanguage::Plain,
        })
    }

    /// Reads the document again as [`Self::load`] does, its file reached as
    /// the administrator: a local file a person may not read. A file
    /// elsewhere, or none, is not read.
    ///
    /// # Errors
    ///
    /// The error of reading, which the document also keeps (see
    /// [`Self::failure`]).
    pub async fn load_as_administrator(&self) -> Result<Loaded, glib::Error> {
        self.idle()?;
        let Some(file) = self.file().filter(|file| file.has_uri_scheme("file")) else {
            return Ok(Loaded::default());
        };
        // Set only once no other read or save runs, which it would redirect.
        self.imp().source.set_location(Some(&administrator(&file)));
        self.load(None).await
    }

    /// Waits until no read or save runs (see `idle`): what a person
    /// asked of a busy document is done once it is, rather than refused. A
    /// read or save begun without an await after this one ends is not
    /// refused.
    pub async fn until_idle(&self) {
        let woken: Rc<Cell<Option<std::task::Waker>>> = Rc::default();
        let waking = Rc::clone(&woken);
        let watch = Watch {
            document: self,
            handler: Some(self.connect_busy_notify(move |_| {
                waking.take().into_iter().for_each(std::task::Waker::wake);
            })),
        };
        std::future::poll_fn(|context| {
            if self.busy() {
                woken.set(Some(context.waker().clone()));
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(())
            }
        })
        .await;
        drop(watch);
    }

    /// What the person last did to the document: a token that changes with
    /// every change of its text outside a read, and with every read.
    #[must_use]
    pub fn revision(&self) -> u64 {
        let imp = self.imp();
        imp.changes.get().wrapping_add(u64::from(imp.reads.get()))
    }

    /// Refuses a read or a save while another runs: one at a time, so that
    /// a read's end does not mark the document read while another still
    /// writes its text in, nor a save write text half read. Upstream's
    /// `_editor_document_load_async` asserts that no load runs.
    ///
    /// # Errors
    ///
    /// A busy error, where the document is busy.
    fn idle(&self) -> Result<(), glib::Error> {
        if self.busy() {
            return Err(glib::Error::new(
                gio::IOErrorEnum::Busy,
                "the document is being read or saved",
            ));
        }
        Ok(())
    }

    /// Reads the document as [`Self::load_in`] does, its file in the
    /// encoding GtkSourceView detects.
    ///
    /// # Errors
    ///
    /// The error of reading, which the document also keeps (see
    /// [`Self::failure`]).
    pub async fn load(&self, syntax: Option<&SessionLanguage>) -> Result<Loaded, glib::Error> {
        self.load_in(syntax, None).await
    }

    /// Reads the document: from its draft where one exists, else from its
    /// file, in `charset` where a person chose one, else in the encoding
    /// GtkSourceView detects; else leaves it empty. `syntax` is the language
    /// a person chose for it before, which the session remembers.
    ///
    /// # Errors
    ///
    /// The error of reading, which the document also keeps (see
    /// [`Self::failure`]).
    pub async fn load_in(
        &self,
        syntax: Option<&SessionLanguage>,
        charset: Option<&str>,
    ) -> Result<Loaded, glib::Error> {
        self.idle()?;
        self.mark_busy();
        self.set_loading(true);
        self.clear_failure();
        self.set_suggest_admin(false);
        let result = self.read(syntax, charset).await;
        if let Err(error) = &result {
            self.track(error);
        }
        self.read_ended(false);
        self.unmark_busy();
        result
    }

    /// Reads the document again from its file, in `charset` where given,
    /// else in the encoding GtkSourceView detects; its draft is set aside.
    ///
    /// # Errors
    ///
    /// The error of reading.
    pub async fn reload(&self, charset: Option<&str>) -> Result<Loaded, glib::Error> {
        self.idle()?;
        let Some(file) = self.file() else {
            return Ok(Loaded::default());
        };
        self.mark_busy();
        self.set_loading(true);
        self.clear_failure();
        let cursor = self.iter_at_mark(&self.get_insert());
        let (line, offset) = (cursor.line(), cursor.line_offset());
        let result = self.read_file(&file, charset).await;
        match &result {
            Ok(_) => {
                self.set_modified(false);
                self.set_was_restored(false);
                self.restore_cursor(line, offset);
                self.discard_draft();
            }
            Err(error) => self.track(error),
        }
        self.read_ended(false);
        self.unmark_busy();
        result
    }

    /// The reading of [`Self::load`].
    async fn read(
        &self,
        syntax: Option<&SessionLanguage>,
        charset: Option<&str>,
    ) -> Result<Loaded, glib::Error> {
        let draft = self.draft_file();
        let draft_exists = draft
            .query_info_future(
                "standard::type",
                gio::FileQueryInfoFlags::NONE,
                glib::Priority::DEFAULT,
            )
            .await
            .is_ok();
        let loaded = if draft_exists {
            let loaded = self.read_draft(&draft).await?;
            self.set_was_restored(true);
            self.set_modified(true);
            loaded
        } else if let Some(file) = self.file() {
            match self.read_file(&file, charset).await {
                Ok(loaded) => loaded,
                Err(error) if error.matches(gio::IOErrorEnum::NotFound) => {
                    // A file named on the command line that is not there
                    // yet: the document is its first text (upstream).
                    self.set_read_only(false);
                    Loaded::default()
                }
                Err(error) => return Err(error),
            }
        } else {
            Loaded::default()
        };
        let start = self.start_iter();
        self.imp().quiet.set(true);
        self.select_range(&start, &start);
        self.imp().quiet.set(false);
        if !draft_exists {
            self.set_modified(self.is_draft() && self.char_count() > 0);
        }
        let manager = sourceview5::LanguageManager::default();
        match syntax {
            Some(SessionLanguage::Plain) => {
                self.imp().language_chosen.set(true);
                self.set_language(None::<&sourceview5::Language>);
            }
            Some(SessionLanguage::Id(id)) if let Some(language) = manager.language(id.as_str()) => {
                self.imp().language_chosen.set(true);
                self.set_language(Some(&language));
            }
            _ => self.guess_language(loaded.content_type.as_deref()),
        }
        let large = loaded.size >= LARGE;
        self.set_highlight_syntax(!large && self.language().is_some());
        self.set_highlight_matching_brackets(!large);
        Ok(loaded)
    }

    /// Reads the document's file -- in `charset` where given, else through
    /// its own `GtkSourceFile` -- and keeps what the file said of itself:
    /// the one way a file is read, whichever way its encoding is known.
    async fn read_file(
        &self,
        file: &gio::File,
        charset: Option<&str>,
    ) -> Result<Loaded, glib::Error> {
        // A file on a volume not mounted is asked again once its volume is
        // mounted; what that second asking does not tell is not known.
        let mut mounted = false;
        let info = loop {
            match file
                .query_info_future(
                    QUERIED,
                    gio::FileQueryInfoFlags::NONE,
                    glib::Priority::DEFAULT,
                )
                .await
            {
                Ok(info) => break Some(info),
                Err(error) if error.matches(gio::IOErrorEnum::NotMounted) && !mounted => {
                    file.mount_enclosing_volume_future(
                        gio::MountMountFlags::NONE,
                        None::<&gio::MountOperation>,
                    )
                    .await?;
                    mounted = true;
                }
                Err(error) if mounted || error.matches(gio::IOErrorEnum::NotSupported) => {
                    break None;
                }
                Err(error) => return Err(error),
            }
        };
        if let Some(charset) = charset {
            self.read_converted(file, charset).await?;
        } else {
            let loader = sourceview5::FileLoader::new(self, &self.imp().source);
            self.loaded_by(&loader).await?;
            self.set_newline_type(loader.newline_type());
            self.set_charset(loader.encoding().charset().to_string());
        }
        self.set_externally_modified(false);
        let found = info.as_ref().map_or_else(Loaded::default, |info| Loaded {
            size: u64::try_from(info.size()).unwrap_or(0),
            content_type: info.content_type().map(|kind| kind.to_string()),
        });
        let read_only = info
            .as_ref()
            .is_some_and(|info| info.boolean("filesystem::readonly"));
        self.set_read_only(read_only);
        self.watch(info.as_ref().and_then(etag_of));
        Ok(found)
    }

    /// Reads `file`'s bytes and converts them from `charset`: the text of
    /// [`Self::read_file`] in an encoding a person chose, which
    /// GtkSourceView's loader cannot be told in its Rust binding.
    async fn read_converted(&self, file: &gio::File, charset: &str) -> Result<(), glib::Error> {
        let (bytes, _) = file.load_contents_future().await?;
        let (text, _) = glib::convert(&bytes, "UTF-8", charset).map_err(|error| match error {
            glib::CvtError::Convert(error)
            | glib::CvtError::IllegalSequence { source: error, .. } => error,
        })?;
        // GLib's conversion into UTF-8 writes UTF-8 alone: read without a
        // second check, which could not fail.
        let text = String::from_utf8_lossy(&text);
        let text = text.as_ref();
        let newline = newline_of(text);
        let text = if self.enables_implicit_trailing_newline() {
            text.strip_suffix(newline.text()).unwrap_or(text)
        } else {
            text
        };
        self.set_text(text);
        self.set_newline_type(newline);
        self.set_charset(charset.to_owned());
        Ok(())
    }

    /// Reads the document's draft through a `GtkSourceFile` of its own, which
    /// leaves the document's file as it is.
    async fn read_draft(&self, draft: &gio::File) -> Result<Loaded, glib::Error> {
        let source = sourceview5::File::new();
        source.set_location(Some(draft));
        let loader = sourceview5::FileLoader::new(self, &source);
        self.loaded_by(&loader).await?;
        self.set_newline_type(loader.newline_type());
        if let Some(file) = self.file() {
            // The file's own state, for the read-only mark and the watch.
            if let Ok(info) = file
                .query_info_future(
                    QUERIED,
                    gio::FileQueryInfoFlags::NONE,
                    glib::Priority::DEFAULT,
                )
                .await
            {
                self.set_read_only(info.boolean("filesystem::readonly"));
                self.watch(etag_of(&info));
            }
        }
        Ok(Loaded::default())
    }

    /// Runs `loader`, its progress shown as the document's: GtkSourceView
    /// tells it, and drops its callbacks, on the main thread, where the
    /// guard of the document lets it be used.
    async fn loaded_by(&self, loader: &sourceview5::FileLoader) -> Result<(), glib::Error> {
        let document = glib::thread_guard::ThreadGuard::new(self.clone());
        gio::GioFuture::new(loader, move |loader, cancellable, send| {
            loader.load_async_with_callback(
                glib::Priority::LOW,
                Some(cancellable),
                move |current, total| document.get_ref().progressed(current, total),
                move |result| send.resolve(result),
            );
        })
        .await
    }

    /// Saves the document to its file, or to `target` where given (and the
    /// document's file becomes `target` once it is saved there, not before,
    /// #31). Where writing is denied on a local file, it is written again as
    /// the administrator (upstream). A document read in part (see
    /// [`Self::is_partial`]) is not written over its own file (#862).
    /// Text changed while the file is written leaves the document modified
    /// and its draft due (upstream lost it, the saver marking the text
    /// unchanged at its end).
    ///
    /// # Errors
    ///
    /// The error of writing; a partial input error where the document was
    /// read in part and `target` is its own file.
    pub async fn save(&self, target: Option<&gio::File>) -> Result<(), glib::Error> {
        let Some(target) = target.cloned().or_else(|| self.file()) else {
            return Err(glib::Error::new(
                gio::IOErrorEnum::InvalidFilename,
                "no file",
            ));
        };
        if self.is_partial() && self.file().is_some_and(|file| file.equal(&target)) {
            return Err(glib::Error::new(
                gio::IOErrorEnum::PartialInput,
                &translated(messages::OPEN_FAILED),
            ));
        }
        self.idle()?;
        self.emit_by_name::<()>("save", &[]);
        self.mark_busy();
        let changes = self.imp().changes.get();
        // Saved elsewhere while read in part, the text written is the part
        // read: the draft, which may hold all of it, is kept, and the text
        // stays locked, its next draft not written over that one (#862).
        let partial = self.is_partial();
        let written = match self.write_to(&target).await {
            Err(error)
                if error.matches(gio::IOErrorEnum::PermissionDenied)
                    && target.has_uri_scheme("file") =>
            {
                self.write_to(&administrator(&target)).await
            }
            written => written,
        };
        if let Ok(file) = &written {
            self.set_was_restored(false);
            self.set_externally_modified(false);
            if self.imp().changes.get() == changes {
                self.imp().needs_draft.set(false);
                if !partial {
                    self.discard_draft();
                }
            } else {
                // Some of the text typed meanwhile may not be in the file:
                // it stays modified, and its draft due.
                self.set_modified(true);
            }
            let etag = file
                .query_info_future(
                    "etag::value",
                    gio::FileQueryInfoFlags::NONE,
                    glib::Priority::DEFAULT,
                )
                .await
                .ok()
                .and_then(|info| etag_of(&info));
            self.watch(etag);
        }
        self.unmark_busy();
        written.map(|_| ())
    }

    /// Writes the text to `target` with GtkSourceView's saver, which marks
    /// the text unchanged and the document's file `target` on success:
    /// `target`, once it is written.
    async fn write_to(&self, target: &gio::File) -> Result<gio::File, glib::Error> {
        let saver = sourceview5::FileSaver::with_target(self, &self.imp().source, target);
        saver.set_encoding(Some(&self.encoding()));
        saver.set_newline_type(self.newline_type());
        // A file changed elsewhere is told to the person before the save
        // (the info bar), so the saver does not refuse it again; characters
        // the encoding cannot hold are written as escapes rather than lost
        // (both as upstream).
        saver.set_flags(
            sourceview5::FileSaverFlags::IGNORE_MODIFICATION_TIME
                | sourceview5::FileSaverFlags::IGNORE_INVALID_CHARS,
        );
        let document = glib::thread_guard::ThreadGuard::new(self.clone());
        gio::GioFuture::new(&saver, move |saver, cancellable, send| {
            saver.save_async_with_callback(
                glib::Priority::DEFAULT,
                Some(cancellable),
                move |current, total| document.get_ref().progressed(current, total),
                move |result| send.resolve(result),
            );
        })
        .await
        .map(|()| target.clone())
    }

    /// Writes the document's draft as its text is now: the text as it would
    /// be saved, in UTF-8, readable by its owner alone, one write after
    /// another. An empty document without a file has no draft, nor has a
    /// document of a file without changes, whose draft is deleted (upstream,
    /// `editor-document.c:1132`): a draft left after the text was undone
    /// back to the file's would be read in place of the file. A write asked
    /// while another runs waits for it, which writes once more for it, and
    /// answers as it ends: a caller that waits finds its text written.
    /// Nothing is written or deleted while the document is being read, or
    /// was read in part: its text is then not the person's, and the draft
    /// on disk, which may hold all of it, is kept as it is.
    ///
    /// # Errors
    ///
    /// The error of writing, which the document also keeps until a write
    /// succeeds or the draft is discarded (see [`Self::draft_failure`]).
    pub async fn write_draft(&self) -> Result<(), glib::Error> {
        let imp = self.imp();
        if imp.drafting.get() {
            imp.draft_again.set(true);
            while imp.drafting.get() {
                glib::timeout_future(DRAFT_TURN).await;
            }
            return self.draft_failure().map_or(Ok(()), Err);
        }
        imp.drafting.set(true);
        let mut result = Ok(());
        loop {
            imp.draft_again.set(false);
            if self.loading() || self.is_partial() {
                imp.drafting.set(false);
                return Ok(());
            }
            imp.needs_draft.set(false);
            if self.draft_due() {
                result = self.write_draft_once().await;
            } else if !self.is_draft() || self.char_count() == 0 {
                self.discard_draft();
            }
            if result.is_err() || !imp.draft_again.get() {
                break;
            }
        }
        imp.drafting.set(false);
        self.set_draft_failure(result.as_ref().err().cloned());
        result
    }

    /// Whether the document has a draft to write: changed text, but for an
    /// empty document without a file.
    #[must_use]
    pub fn draft_due(&self) -> bool {
        self.is_modified() && !(self.is_draft() && self.char_count() == 0)
    }

    /// One write of the draft. A draft discarded while it is written -- the
    /// document saved, read again or its changes discarded meanwhile -- is
    /// deleted again once written, and its writing is not told: the draft
    /// does not come back after its discard.
    async fn write_draft_once(&self) -> Result<(), glib::Error> {
        let discards = self.imp().discards.get();
        // A read begun from here on -- by a handler of `save`, or while the
        // folder is made -- replaces the text, and its text half read is no
        // draft: the write writes nothing then, and the read's end asks the
        // draft due then (`Session::reading_changed`).
        let reads = self.imp().reads.get();
        self.emit_by_name::<()>("save", &[]);
        let contents = self.saved_text();
        let directory = self.imp().drafts.borrow().clone();
        private_directory(&directory).await?;
        if self.imp().reads.get() != reads {
            return Ok(());
        }
        let draft = self.draft_file();
        draft
            .replace_contents_future(
                contents.into_bytes(),
                None,
                false,
                gio::FileCreateFlags::PRIVATE | gio::FileCreateFlags::REPLACE_DESTINATION,
            )
            .await
            .map_err(|(_, error)| error)?;
        if self.imp().discards.get() == discards {
            self.emit_by_name::<()>("draft-written", &[]);
        } else {
            deleted(&draft).await;
        }
        Ok(())
    }

    /// Keeps why the last write of the draft failed, `None` where it
    /// succeeded, told where it changes.
    fn set_draft_failure(&self, failure: Option<glib::Error>) {
        let failed = failure.is_some();
        if self.imp().draft_failure.replace(failure).is_some() != failed {
            self.notify_draft_failed();
        }
    }

    /// The text as GtkSourceView's saver writes it: every line ended with
    /// the document's line end, and one at the end where the buffer keeps
    /// it implicit.
    #[must_use]
    pub fn saved_text(&self) -> String {
        let newline = self.newline_type().text();
        let mut text = String::new();
        let mut line = self.start_iter();
        loop {
            let mut end = line;
            if !end.ends_line() {
                end.forward_to_line_end();
            }
            text.push_str(&self.text(&line, &end, true));
            if !line.forward_line() {
                break;
            }
            text.push_str(newline);
        }
        if self.enables_implicit_trailing_newline() {
            text.push_str(newline);
        }
        text
    }

    /// Deletes the document's draft, without waiting; a draft being written
    /// meanwhile is deleted once written.
    pub fn discard_draft(&self) {
        let imp = self.imp();
        imp.discards.set(imp.discards.get().wrapping_add(1));
        self.set_draft_failure(None);
        self.emit_by_name::<()>("draft-discarded", &[]);
        let draft = self.draft_file();
        glib::spawn_future_local(async move { deleted(&draft).await });
    }

    /// Whether the buffer keeps a last line end that is not shown.
    fn enables_implicit_trailing_newline(&self) -> bool {
        self.is_implicit_trailing_newline()
    }

    /// Notes the read or save that begins, the document idle before it
    /// (`Self::idle`).
    fn mark_busy(&self) {
        let imp = self.imp();
        imp.busy.set(true);
        imp.busy_progress.set(0.0);
        self.notify_busy_progress();
        self.notify_busy();
    }

    /// Notes the read or save that ends.
    fn unmark_busy(&self) {
        let imp = self.imp();
        imp.busy.set(false);
        imp.busy_progress.set(1.0);
        self.notify_busy_progress();
        self.notify_busy();
    }

    /// Notes the progress of a load or save: `current` of `total` bytes.
    fn progressed(&self, current: i64, total: i64) {
        // GtkSourceView tells no progress of nothing; a total of none would
        // be counted as one byte.
        #[expect(clippy::cast_precision_loss, reason = "a fraction for a progress bar")]
        let fraction = (current as f64 / total.max(1) as f64).clamp(0.0, 1.0);
        self.imp().busy_progress.set(fraction);
        self.notify_busy_progress();
    }

    /// Keeps `error` as the last load's, and offers to open the file as the
    /// administrator where reading it was denied.
    fn track(&self, error: &glib::Error) {
        self.imp().failure.replace(Some(error.clone()));
        self.set_suggest_admin(
            error.matches(gio::IOErrorEnum::PermissionDenied) && !self.is_administrator(),
        );
        self.notify_had_error();
    }

    /// Forgets the last load's error, told where there was one: the page
    /// makes the text editable again.
    fn clear_failure(&self) {
        if self.imp().failure.take().is_some() {
            self.notify_had_error();
        }
    }

    /// Ends a read: its text is due a draft where it is `unwritten`, held
    /// nowhere else, as standard input's is. `loading` is notified last, so
    /// that its handlers see the state the read leaves.
    ///
    /// A person's edit during the read is not told apart: GtkSourceView's
    /// loader holds one user action from its first write to its close
    /// (`gtksourcebufferoutputstream.c`), within which the view's edits
    /// fall too.
    fn read_ended(&self, unwritten: bool) {
        self.imp().needs_draft.set(unwritten);
        self.set_loading(false);
    }

    /// Sets whether the document is being read, one read at a time
    /// (`Self::idle`): each read sets it, and then unsets it.
    fn set_loading(&self, loading: bool) {
        if loading {
            self.imp().reads.set(self.imp().reads.get().wrapping_add(1));
        }
        self.imp().loading.set(loading);
        self.notify_loading();
    }

    /// Sets whether the document came from its draft.
    fn set_was_restored(&self, restored: bool) {
        if self.imp().was_restored.replace(restored) != restored {
            self.notify_was_restored();
        }
    }

    /// Sets whether the file changed elsewhere since it was read.
    pub fn set_externally_modified(&self, modified: bool) {
        if self.imp().externally_modified.replace(modified) != modified {
            self.notify_externally_modified();
        }
    }

    /// Sets whether opening the file as the administrator is offered.
    fn set_suggest_admin(&self, suggest: bool) {
        if self.imp().suggest_admin.replace(suggest) != suggest {
            self.notify_suggest_admin();
        }
    }

    /// Sets whether the file's file system is read-only.
    fn set_read_only(&self, read_only: bool) {
        if self.imp().read_only.replace(read_only) != read_only {
            self.notify_read_only();
        }
    }

    /// Watches the document's file for changes made elsewhere, from its
    /// entity tag `etag`: a change is told where the tag differs, asked
    /// without blocking (upstream asked synchronously, #9).
    fn watch(&self, etag: Option<String>) {
        let imp = self.imp();
        imp.etag.replace(etag);
        imp.etag_queries.set(imp.etag_queries.get() + 1);
        if let Some(monitor) = imp.monitor.take() {
            monitor.cancel();
        }
        let Some(file) = self.file().filter(gio::File::is_native) else {
            return;
        };
        // GIO watches every file, polling one it has no other monitor for:
        // without a cancellable it gives no error (g_file_monitor_file asks
        // a file's own monitor with no error to fill, and polls where that
        // fails). The binding answers a result all the same; an error is said.
        // GIO has no asynchronous form of the call, and its monitor is no
        // object another thread may hand over: it is made here, for a
        // native file alone, which is a watch the kernel adds, no read.
        let monitor = match file.monitor_file(
            gio::FileMonitorFlags::WATCH_HARD_LINKS,
            None::<&gio::Cancellable>,
        ) {
            Ok(monitor) => monitor,
            Err(error) => {
                atomos_desktop_kit::journal::failed(
                    atomos_journal::Priority::Warning,
                    "watching a file for changes",
                    &error,
                );
                return;
            }
        };
        monitor.connect_changed(glib::clone!(
            #[weak(rename_to = document)]
            self,
            #[strong]
            file,
            move |_, _, _, event| {
                if matches!(
                    event,
                    gio::FileMonitorEvent::ChangesDoneHint
                        | gio::FileMonitorEvent::Deleted
                        | gio::FileMonitorEvent::Created
                        | gio::FileMonitorEvent::Renamed
                        | gio::FileMonitorEvent::MovedIn
                        | gio::FileMonitorEvent::MovedOut
                        | gio::FileMonitorEvent::AttributeChanged
                ) {
                    document.check_changed(&file);
                }
            }
        ));
        imp.monitor.replace(Some(monitor));
    }

    /// Asks the entity tag of `file`, the document's file as it was watched,
    /// and marks the document externally modified where it is not the one
    /// last read or written. A query that ends after the next read or write
    /// is ignored (upstream compared an answer with whichever tag it then
    /// held, #10).
    fn check_changed(&self, file: &gio::File) {
        let file = file.clone();
        let query = self.imp().etag_queries.get();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = document)]
            self,
            async move {
                let etag = file
                    .query_info_future(
                        "etag::value",
                        gio::FileQueryInfoFlags::NONE,
                        glib::Priority::DEFAULT,
                    )
                    .await
                    .ok()
                    .and_then(|info| etag_of(&info));
                let imp = document.imp();
                if imp.etag_queries.get() != query || document.busy() {
                    return;
                }
                if etag != *imp.etag.borrow() {
                    document.set_externally_modified(true);
                }
            }
        ));
    }

    /// The cursor moved: a person's jump where no edit or load moved it.
    fn cursor_moved(&self) {
        let imp = self.imp();
        if !imp.editing.get() && !imp.loading.get() && !imp.quiet.get() {
            self.emit_by_name::<()>("cursor-jumped", &[]);
        }
    }

    /// The document's file changed: its title, and its language.
    fn location_changed(&self) {
        self.emit_by_name::<()>("title-changed", &[]);
        self.notify_file();
    }

    /// Guesses the language of a document without one from its first line,
    /// once that line is ended (a `#!` line, an XML declaration).
    fn guess_language_from_content(&self) {
        if self.language().is_none() && !self.imp().language_chosen.get() {
            self.guess_language(None);
            self.set_highlight_syntax(self.language().is_some());
        }
    }

    /// Sets the language GtkSourceView guesses from the file's name, and its
    /// content type or else the type guessed from the text's start.
    fn guess_language(&self, content_type: Option<&str>) {
        let name = self.file().and_then(|file| file.basename());
        let name = name.as_deref().and_then(Path::to_str);
        let start = self.start_iter();
        let mut end = start;
        end.forward_chars(4096);
        let head = self.text(&start, &end, true);
        let guessed = match content_type {
            Some(content_type) => glib::GString::from(content_type),
            None => gio::content_type_guess(name, head.as_bytes()).0,
        };
        let language = sourceview5::LanguageManager::default().guess_language(name, Some(&guessed));
        self.set_language(language.as_ref());
    }

    /// Connects `f` to the document's title changing.
    pub fn connect_title_changed<F: Fn(&Self) + 'static>(&self, f: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "title-changed",
            false,
            glib::closure_local!(move |document: &Self| f(document)),
        )
    }

    /// Connects `f` to a person moving the cursor.
    pub fn connect_cursor_jumped<F: Fn(&Self) + 'static>(&self, f: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "cursor-jumped",
            false,
            glib::closure_local!(move |document: &Self| f(document)),
        )
    }
}

/// The text of a line end.
trait NewlineText {
    /// The characters of the line end.
    fn text(self) -> &'static str;
}

impl NewlineText for sourceview5::NewlineType {
    fn text(self) -> &'static str {
        match self {
            Self::Cr => "\r",
            Self::CrLf => "\r\n",
            _ => "\n",
        }
    }
}

/// The line end `text` ends its first line with, else the line feed.
fn newline_of(text: &str) -> sourceview5::NewlineType {
    match text.find(['\r', '\n']) {
        Some(at) if text[at..].starts_with("\r\n") => sourceview5::NewlineType::CrLf,
        Some(at) if text[at..].starts_with('\r') => sourceview5::NewlineType::Cr,
        _ => sourceview5::NewlineType::Lf,
    }
}

/// Whether `character` parts the words of a title: white space, or a
/// character of the Common or Latin script that is neither a letter nor a
/// digit (upstream's rule, with GLib's Unicode tables).
fn separator(character: char) -> bool {
    use glib::Unichar as _;
    character.is_whitespace()
        || (!character.is_alphanumeric()
            && matches!(
                character.script(),
                glib::UnicodeScript::Common | glib::UnicodeScript::Latin
            ))
}

/// The entity tag `info` holds, where its file system gave one: read as an
/// attribute, for `g_file_info_get_etag` is a critical where the file
/// system leaves it out of the attributes it answers (a resource's).
fn etag_of(info: &gio::FileInfo) -> Option<String> {
    info.attribute_string(gio::FILE_ATTRIBUTE_ETAG_VALUE)
        .map(|etag| etag.to_string())
}

/// The name of `file` as it is shown.
#[must_use]
pub fn display_name(file: &gio::File) -> String {
    file.basename().map_or_else(
        || file.uri().to_string(),
        |name| glib::filename_display_name(name).to_string(),
    )
}

/// Deletes `draft`, a draft's file, where it is there; a failure is said to
/// the journal.
async fn deleted(draft: &gio::File) {
    if let Err(error) = draft.delete_future(glib::Priority::DEFAULT).await
        && !error.matches(gio::IOErrorEnum::NotFound)
    {
        atomos_desktop_kit::journal::failed(
            atomos_journal::Priority::Warning,
            "deleting a draft",
            &error,
        );
    }
}

/// The watch of [`Document::until_idle`] on its document's busy state,
/// let go with it, even where the wait is dropped before it ends.
struct Watch<'a> {
    /// The document watched.
    document: &'a Document,
    /// The handler of its `busy` notification.
    handler: Option<glib::SignalHandlerId>,
}

impl Drop for Watch<'_> {
    fn drop(&mut self) {
        let document = self.document;
        self.handler
            .take()
            .into_iter()
            .for_each(|handler| document.disconnect(handler));
    }
}

/// `file`, local, as the administrator reaches it.
fn administrator(file: &gio::File) -> gio::File {
    gio::File::for_uri(&format!(
        "{ADMINISTRATOR}://{}",
        file.uri().trim_start_matches("file://")
    ))
}

/// Makes `directory` and its parents where missing, on GIO's pool, the new
/// ones readable by their owner alone, and `directory` itself so where it
/// was there already: the program's data directory, its drafts and its
/// print settings are its owner's alone (upstream made them 0770, #44, #99).
///
/// # Errors
///
/// The error of making the directory or of setting its mode, said whole.
pub(crate) async fn private_directory(directory: &Path) -> Result<(), glib::Error> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let directory = directory.to_owned();
    let made = gio::spawn_blocking(move || {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)?;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
    })
    .await;
    crate::worker::joined(made)
        .map_err(|error| glib::Error::new(gio::IOErrorEnum::Failed, &atomos_journal::said(&error)))
}
