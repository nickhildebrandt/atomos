// SPDX-License-Identifier: GPL-3.0-or-later

//! The document's subclass: GtkSourceView's buffer with the file it was
//! read from, its draft, its encoding and line ends, and the state of its
//! loading and saving (GNOME Text Editor 51.0's `EditorDocument`,
//! `src/editor-document.c`).

use std::cell::{Cell, RefCell};
use std::sync::LazyLock;

use atomos_text_editor_model::weight::Wrapped;
use glib::subclass::Signal;
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use sourceview5::prelude::*;
use sourceview5::subclass::prelude::*;

/// The document's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::Document)]
pub struct Document {
    /// The file the document is read from and saved to: its location, and
    /// what GtkSourceView learnt of it when it was read (its compression,
    /// its time of change).
    #[property(name = "file", get = |imp: &Self| imp.source.location(), type = Option<gio::File>)]
    pub(super) source: sourceview5::File,
    /// The name of the document's draft, a UUID the session keeps.
    #[property(get)]
    pub(super) draft_id: RefCell<String>,
    /// The character set the document is saved in; `UTF-8` until one is
    /// read or chosen.
    #[property(get, set = Self::set_charset, explicit_notify)]
    pub(super) charset: RefCell<String>,
    /// The width of a tab in columns, as the page's view draws it: the
    /// visual columns a cursor is placed at are counted with it.
    #[property(get, set, minimum = 1, maximum = 32, default = 8)]
    pub(super) tab_width: Cell<u32>,
    /// How many changes the text had outside loads, so that a save tells
    /// whether the text changed while it was written.
    pub(super) changes: Cell<u64>,
    /// The line ends the document is saved with.
    #[property(get, set = Self::set_newline_type, explicit_notify, builder(sourceview5::NewlineType::Lf))]
    pub(super) newline_type: Cell<sourceview5::NewlineType>,
    /// Whether a read or a save runs, one at a time (`Document::idle`).
    #[property(get)]
    pub(super) busy: Cell<bool>,
    /// How far the current operation is, from 0 to 1.
    #[property(get, explicit_notify)]
    pub(super) busy_progress: Cell<f64>,
    /// Whether the document is being read.
    #[property(get, explicit_notify)]
    pub(super) loading: Cell<bool>,
    /// Whether the person may not write the file: its file system is
    /// read-only, or the file is not writable for them (`access(2)`'s
    /// `W_OK`, as GIO's `access::can-write` asks it).
    #[property(get)]
    pub(super) read_only: Cell<bool>,
    /// Whether the document's character set is the one its file was last
    /// written in, rather than read in.
    pub(super) charset_written: Cell<bool>,
    /// Whether the last read was in an encoding the person chose.
    pub(super) charset_chosen: Cell<bool>,
    /// Whether the session lists the draft read next as showing codes.
    pub(super) codes_listed: Cell<bool>,
    /// The step of the reading order that chose the encoding the file was
    /// last read in, and that encoding's character set; `None` where no
    /// file was read, the person chose the encoding, the text came from a
    /// draft, the file has no local path, which GtkSourceView's loader
    /// reads unexamined, or once the file was written in another encoding.
    /// The property tells whether the encoding was guessed -- the legacy
    /// set of the person's language, or ISO 8859-1 as the last resort --,
    /// which the page says, with Reopen With Encoding.
    #[property(
        name = "encoding-guessed",
        get = |imp: &Self| imp.reading.borrow().as_ref().is_some_and(|(step, _)| super::guessed(*step)),
        type = bool
    )]
    pub(super) reading: RefCell<Option<(atomos_text_editor_model::encoding::Step, String)>>,
    /// Whether the text changed since its draft was last written.
    pub(super) needs_draft: Cell<bool>,
    /// How many reads began, counted round: a draft write that sees it
    /// change writes nothing.
    pub(super) reads: Cell<u32>,
    /// Whether the text came from a draft rather than the file.
    #[property(get, explicit_notify)]
    pub(super) was_restored: Cell<bool>,
    /// When the draft the text was last read from was last changed: what
    /// the restored bar names.
    pub(super) draft_changed: Cell<Option<std::time::SystemTime>>,
    /// Whether the file was changed by another program since it was read.
    #[property(get, explicit_notify)]
    pub(super) externally_modified: Cell<bool>,
    /// Whether a save by hand was refused since then, for it would have
    /// written over the other program's change: the person's text is not
    /// in the file. Never without `externally_modified`.
    #[property(get, explicit_notify)]
    pub(super) overwrite_refused: Cell<bool>,
    /// The file's new name, where another program renamed it within its
    /// folder since it was read or written: the file of the same device and
    /// inode under another name. Never without `externally_modified`.
    #[property(get, explicit_notify)]
    pub(super) renamed_to: RefCell<Option<gio::File>>,
    /// Whether the text is only the part an earlier read in part took in,
    /// the draft and the file gone since it: a read again found nothing.
    #[property(get, explicit_notify)]
    pub(super) remnant: Cell<bool>,
    /// Whether the last load failed, and why.
    #[property(name = "had-error", get = |imp: &Self| imp.failure.borrow().is_some(), type = bool)]
    pub(super) failure: RefCell<Option<glib::Error>>,
    /// Whether text is being inserted, or deleted, which moves the cursor
    /// without a person moving it.
    pub(super) editing: Cell<bool>,
    /// Whether the next move of the cursor is not a jump a person made.
    pub(super) quiet: Cell<bool>,
    /// Whether a person chose the language, which no guess overrides.
    pub(super) language_chosen: Cell<bool>,
    /// Why the document is shown in the large-file mode, where it is; the
    /// property tells whether it is.
    #[property(name = "large-file", get = |imp: &Self| imp.large_file_mode.get().is_some(), type = bool)]
    pub(super) large_file_mode: Cell<Option<super::LargeFileMode>>,
    /// The language the large-file mode set aside, set again as it is left.
    pub(super) withheld_language: RefCell<Option<sourceview5::Language>>,
    /// Where the text read was broken to be shown, where a line of it was
    /// longer than the model's bound (the desktop's rule R12.7): the breaks
    /// that the text as it is saved leaves out, and that no edit but a
    /// read's moves (`Document::is_locked`).
    pub(super) wrapped: RefCell<Option<Wrapped>>,
    /// The watch on the file, while the document has a native one.
    pub(super) monitor: RefCell<Option<gio::FileMonitor>>,
    /// The file's stamp (its entity tag, size, device and inode) when it was
    /// last read or written, or the one the session listed with a restored
    /// draft: what the watch and a save that names no file compare the file
    /// with.
    #[property(get, explicit_notify)]
    pub(super) stamp: RefCell<Option<String>>,
    /// How many queries of the stamp were started, so that one that ends
    /// after the file was read again is ignored.
    pub(super) stamp_queries: Cell<u64>,
    /// How many checks of the watch were started, so that of checks that
    /// overlap only the newest tells.
    pub(super) watch_checks: Cell<u64>,
    /// Whether a draft is being written, and whether another is due after.
    pub(super) drafting: Cell<bool>,
    /// Whether the text changed while a draft was being written.
    pub(super) draft_again: Cell<bool>,
    /// How many times the draft was discarded: a draft write that ends
    /// after a discard deletes what it wrote, rather than bring the draft
    /// back.
    pub(super) discards: Cell<u64>,
    /// What the last discard's draft was superseded by, `None` where the
    /// person agreed to lose it: a write that ends after the discard ends
    /// what it wrote the same way.
    pub(super) discarded_for: RefCell<Option<atomos_drafts::Newer>>,
    /// Why the last write of the draft failed, until one succeeds or the
    /// draft is discarded: the page says it.
    #[property(name = "draft-failed", get = |imp: &Self| imp.draft_failure.borrow().is_some(), type = bool)]
    pub(super) draft_failure: RefCell<Option<glib::Error>>,
    /// Whether a person's edit runs: GTK's view, its input methods and its
    /// clipboard edit within a user action, a program's own edits outside
    /// one.
    pub(super) user_action: Cell<bool>,
    /// The directory the drafts are written in.
    pub(super) drafts: RefCell<std::path::PathBuf>,
    /// Whether the blanks lines end in are trimmed when the document is
    /// saved, as the page's settings answer it; never in a draft, which
    /// keeps the text as typed.
    #[property(get, set)]
    pub(super) trim_trailing_whitespace: Cell<bool>,
    /// Whether the document is written with a byte order mark, as its
    /// `.editorconfig` says; `None` where it says nothing of it, and the
    /// text's own mark, where it has one, is written as it is.
    pub(super) byte_order_mark: Cell<Option<bool>>,
}

impl Default for Document {
    fn default() -> Self {
        Self {
            source: sourceview5::File::new(),
            draft_id: RefCell::new(glib::uuid_string_random().to_string()),
            charset: RefCell::new("UTF-8".to_owned()),
            tab_width: Cell::new(8),
            changes: Cell::new(0),
            newline_type: Cell::new(sourceview5::NewlineType::Lf),
            busy: Cell::new(false),
            busy_progress: Cell::new(0.0),
            loading: Cell::new(false),
            read_only: Cell::new(false),
            charset_written: Cell::new(false),
            charset_chosen: Cell::new(false),
            codes_listed: Cell::new(false),
            reading: RefCell::new(None),
            needs_draft: Cell::new(false),
            reads: Cell::new(0),
            was_restored: Cell::new(false),
            draft_changed: Cell::new(None),
            externally_modified: Cell::new(false),
            overwrite_refused: Cell::new(false),
            renamed_to: RefCell::new(None),
            remnant: Cell::new(false),
            failure: RefCell::new(None),
            editing: Cell::new(false),
            quiet: Cell::new(false),
            language_chosen: Cell::new(false),
            large_file_mode: Cell::new(None),
            withheld_language: RefCell::new(None),
            wrapped: RefCell::new(None),
            monitor: RefCell::new(None),
            stamp: RefCell::new(None),
            stamp_queries: Cell::new(0),
            watch_checks: Cell::new(0),
            drafting: Cell::new(false),
            draft_again: Cell::new(false),
            discards: Cell::new(0),
            discarded_for: RefCell::new(None),
            draft_failure: RefCell::new(None),
            user_action: Cell::new(false),
            drafts: RefCell::new(std::path::PathBuf::new()),
            trim_trailing_whitespace: Cell::new(false),
            byte_order_mark: Cell::new(None),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Document {
    const NAME: &'static str = "AtomosTextEditorDocument";
    type Type = super::Document;
    type ParentType = sourceview5::Buffer;
}

#[glib::derived_properties]
impl ObjectImpl for Document {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            vec![
                // Right before the document is saved or its draft written.
                Signal::builder("save").build(),
                // When the cursor was moved by a person rather than by an
                // edit: the page shows its position for a moment.
                Signal::builder("cursor-jumped").build(),
                // When the title changed: a document without a file takes
                // its title from its first words.
                Signal::builder("title-changed").build(),
                // When the draft was written, and when it was deleted: the
                // session lists the drafts it keeps.
                Signal::builder("draft-written").build(),
                Signal::builder("draft-discarded").build(),
            ]
        });
        SIGNALS.as_ref()
    }

    fn constructed(&self) {
        self.parent_constructed();
        let document = self.obj();
        // Upstream's default where no settings provider says otherwise.
        document.set_implicit_trailing_newline(true);
        document.connect_cursor_moved(super::Document::cursor_moved);
        // A person's edit while the text is read, after its read failed, or
        // of a file they may not write, and any edit of a wrapped text but
        // a read's, is stopped before any handler sees it
        // (`Document::is_locked`): the view stays editable, for an
        // uneditable view breaks input methods (upstream's #454).
        document.connect_insert_text(|document, _, _| {
            if document.is_locked() {
                document.stop_signal_emission_by_name("insert-text");
            }
        });
        document.connect_delete_range(|document, _, _| {
            if document.is_locked() {
                document.stop_signal_emission_by_name("delete-range");
            }
        });
        self.source.connect_location_notify(glib::clone!(
            #[weak]
            document,
            move |_| document.location_changed()
        ));
    }

    fn dispose(&self) {
        if let Some(monitor) = self.monitor.take() {
            monitor.cancel();
        }
    }
}

impl TextBufferImpl for Document {
    fn changed(&self) {
        if !self.loading.get() {
            self.needs_draft.set(true);
            self.changes.set(self.changes.get().wrapping_add(1));
            if self.drafting.get() {
                self.draft_again.set(true);
            }
        }
        self.parent_changed();
    }

    fn insert_text(&self, iter: &mut gtk::TextIter, new_text: &str) {
        let line = iter.line();
        let offset = iter.offset();
        self.editing.set(true);
        self.parent_insert_text(iter, new_text);
        self.editing.set(false);
        if self.loading.get() {
            return;
        }
        let document = self.obj();
        if usize::try_from(offset)
            .is_ok_and(|offset| offset < atomos_text_editor_model::title::MOST)
            && document.file().is_none()
        {
            document.emit_by_name::<()>("title-changed", &[]);
        }
        if !self.busy.get() && line == 0 && new_text.contains('\n') {
            document.guess_language_from_content();
        }
    }

    // An undo or a redo is no user action, and goes past the lock of a
    // person's edits (`Document::is_locked`): it is stopped where the
    // document holds them -- the history kept while a read runs, and after
    // it failed.
    fn undo(&self) {
        if !self.obj().holds_edits() {
            self.parent_undo();
        }
    }

    fn redo(&self) {
        if !self.obj().holds_edits() {
            self.parent_redo();
        }
    }

    fn begin_user_action(&self) {
        self.user_action.set(true);
        self.parent_begin_user_action();
    }

    fn end_user_action(&self) {
        self.parent_end_user_action();
        self.user_action.set(false);
    }

    fn delete_range(&self, start: &mut gtk::TextIter, end: &mut gtk::TextIter) {
        let offset = start.offset();
        self.editing.set(true);
        self.parent_delete_range(start, end);
        self.editing.set(false);
        if self.loading.get() {
            return;
        }
        let document = self.obj();
        if usize::try_from(offset)
            .is_ok_and(|offset| offset < atomos_text_editor_model::title::MOST)
            && document.file().is_none()
        {
            document.emit_by_name::<()>("title-changed", &[]);
        }
    }
}

impl BufferImpl for Document {}

impl Document {
    /// Sets the character set, told where it changes (upstream adopted a
    /// read file's set without telling anybody, #873).
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the property setter's signature"
    )]
    fn set_charset(&self, charset: String) {
        if self.charset.replace(charset.clone()) != charset {
            self.obj().notify_charset();
        }
    }

    /// Sets the line ends, told where they change.
    fn set_newline_type(&self, newline_type: sourceview5::NewlineType) {
        if self.newline_type.replace(newline_type) != newline_type {
            self.obj().notify_newline_type();
        }
    }
}
