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
//! (upstream's drafts did not, #45): one after another, into the app's
//! store of unsaved work ([`crate::drafts`]), whole or not at all, readable
//! by their owner alone (#44), off the main thread (#94).

mod imp;

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use atomos_drafts::{Confirmation, Ending, Newer};
use atomos_quantity_notation::{Rounding, Stored};
use atomos_text_editor_model::position::Position;
use atomos_text_editor_model::session::{
    Language as SessionLanguage, Position as SessionPosition, Selection,
};
use atomos_text_editor_model::weight::{self, Weight};
use atomos_text_editor_model::{arguments::Target, editing, encoding, title};
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use sourceview5::prelude::*;

use crate::consent::Consent;
use crate::messages::{self, filled, translated};
use crate::worker::{Examined, Kind};

/// A document of this many characters or more is large, and shown in the
/// large-file mode ([`LargeFileMode::Large`]): 10 MiB of text, counted in
/// characters rather than the file's bytes, so that a draft and standard
/// input are weighed as a file is. Measurement 0202: the largest size whose
/// highlighted frames stay within R20.2's 8 ms -- a jump to the end of 10
/// MiB of C draws in 4.8 ms, of 32 MiB in 10.5 ms --, the highlighting
/// costing 240 MiB there once the whole text is seen.
pub const LARGE: u64 = 10 * 1024 * 1024;

/// A document with a line of more characters than this is shown in the
/// large-file mode ([`LargeFileMode::LongLine`]). Measurement 0202: the
/// longest line whose highlighted keystroke stays within R20.2's 8 ms of
/// frame and is answered within 100 ms -- 6.4 ms and 58 ms at 5,000
/// characters of C, 15.6 ms and 189 ms at 10,000 --; in the mode a line of
/// 10,000 answers in 6.7 ms.
pub const LONG_LINE: u64 = 5_000;

/// A file of more bytes than this is refused before it is read, with an
/// error naming its size ([`refusal`]): 400 MB.
/// Measurement 0202: read in under a minute (125 to 156 ms a mebibyte) and
/// held in under 4 GiB in either shape measured, lines of 80 characters
/// (3.7 bytes resident a byte read) and of 28 (8.6) -- read into a
/// document without a page, which measurement 0418 found the read's cost
/// alone; a page laid out what was read as it came in, 4.5 s for 10 MiB.
/// The size is to be measured again read into a page, its text moved into
/// the document once read (the desktop's rule R12.6; roadmap M12.111).
pub const LARGEST: u64 = 400_000_000;

/// Why a document is shown in the large-file mode: its syntax and its
/// matching brackets not highlighted, and its page saying why, until a
/// person asks for the highlighting anyway (upstream's `IS_LARGE_FILE`,
/// which knew only a file's size).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LargeFileMode {
    /// The text has [`LARGE`] characters or more.
    Large,
    /// A line of the text has more than [`LONG_LINE`] characters.
    LongLine,
}

/// The error a file of `size` bytes is refused with before it is read,
/// where it is larger than [`LARGEST`]: GtkSourceView's own "too big",
/// naming the file's size, rounded up so that it reads larger than the
/// largest it exceeds, and the largest (CONTRIBUTING §5d rule 55).
#[must_use]
pub fn refusal(size: u64) -> Option<glib::Error> {
    (size > LARGEST).then(|| {
        let notation = atomos_desktop_kit::numbers::notation();
        glib::Error::new(
            sourceview5::FileLoaderError::TooBig,
            &messages::filled(
                messages::FILE_TOO_LARGE,
                &[
                    &Stored(size).written_rounded(Rounding::Up, &notation),
                    &Stored(LARGEST).written(&notation),
                ],
            ),
        )
    })
}

/// The main loop's priority a read's steps are dispatched at, and the
/// steps that move its text into the document (the desktop's rule R12.6):
/// after the frames (`GDK_PRIORITY_REDRAW`) and the person's input, so
/// that the window is drawn and answers while the read runs, and before
/// `GtkTextView`'s validation (`GTK_TEXT_VIEW_PRIORITY_VALIDATE`), its
/// background layout of the whole text, so that the read does not wait for
/// any view's. A read writes into a buffer no view shows
/// ([`Document::scratch`]), and its text is moved into the document once
/// it has ended ([`Document::moved_in`]): a page laid out what was read as
/// it came in, GtkSourceView's loader writing 8 KiB a step, and took 4.5 s
/// to read 10 MiB of C at upstream's `G_PRIORITY_LOW`, up to 38 s on a
/// loaded machine, where the read alone takes 0.12 s; now 0.31 s
/// (measurement 0418).
const READ_PRIORITY: i32 = gtk::TEXT_VIEW_PRIORITY_VALIDATE.cast_signed() - 1;

// The frames go before a read: its priority is a greater number.
const _: () = assert!(READ_PRIORITY > gtk::gdk::PRIORITY_REDRAW.cast_signed());

/// How many characters of a text read are moved into the document at a
/// step, between which the window is drawn and answers (the desktop's rule
/// R12.6); a step takes one more only to keep a line end of two characters
/// whole. Measurement 0418: 10 MiB of C opened in a page in the same time
/// at a mebibyte a step and at a quarter of one, its longest dispatch 20
/// to 32 ms at a mebibyte, beyond a frame of 60 Hz, and 12 to 16 ms at a
/// quarter but for one round of 20.
pub const SLICE: usize = 256 * 1024;

/// How many lines at most a step of [`SLICE`] moves: GTK's buffer costs a
/// step by its lines as well as by its characters, and steps of a slice of
/// lines of four characters, 52,429 lines each, held the main loop 23 to
/// 25 ms, where steps of prose, about 3,300 lines each, held it 9 to 15 ms
/// at most; bounded by this many lines, the longest turn of the loop of 1,
/// 5 and 10 MiB of short lines was 8 to 9 ms (measurement 0483).
pub const SLICE_LINES: usize = 8 * 1024;

/// Where a stream read into a document comes from: standard input.
const STANDARD_INPUT: &str = "/dev/stdin";

/// The byte order mark, as a character of the text.
const BYTE_ORDER_MARK: char = '\u{feff}';

/// The attributes read of a file before it is loaded: its stamp's
/// ([`STAMPED`]) among them.
const QUERIED: &str = "standard::size,standard::content-type,filesystem::readonly,\
                       access::can-write,etag::value,unix::device,unix::inode";

/// The attributes a file's stamp is made of ([`stamp_of`]).
const STAMPED: &str = "etag::value,standard::size,unix::device,unix::inode";

/// The attributes read of a file once it is written: its stamp for the
/// watch, and whether the person may write it.
const WRITTEN: &str =
    "filesystem::readonly,access::can-write,etag::value,standard::size,unix::device,unix::inode";

/// How often a write of the draft asked while another runs looks whether
/// the other ended.
const DRAFT_TURN: std::time::Duration = std::time::Duration::from_millis(20);

glib::wrapper! {
    /// One document: a GtkSourceView buffer with its file and draft.
    pub struct Document(ObjectSubclass<imp::Document>)
        @extends sourceview5::Buffer, gtk::TextBuffer;
}

/// Who asked for a save, which decides what the save may do beyond
/// writing the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Saving {
    /// A person: the text is made as the page's settings say -- its blanks
    /// trimmed, its byte order mark put or taken -- and written over a file
    /// another program changed only where they named it (Save As).
    ByHand,
    /// The document itself, a moment after an edit: its blanks trimmed as
    /// the settings say but on the lines the cursor and the selection
    /// occupy, its byte order mark as it stands, and never written over a
    /// file another program changed.
    Automatically,
}

/// What another program did to a document's file since the document last
/// read or wrote it, as its stamp says ([`Document::changed_elsewhere`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Elsewhere {
    /// Nothing: the file has the stamp kept then, or is still not there.
    Unchanged,
    /// The file has another stamp: written since, or made where none was.
    Changed,
    /// The file is gone: it was there then, and is not now.
    Gone,
}

/// Where the text a read leaves in a document came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// The document's draft.
    Draft,
    /// The document's file.
    File,
    /// Nowhere: neither a draft nor a file was there, and the read left
    /// the text as it found it -- what a person typed while it ran, or what
    /// an earlier read left, its file gone since -- held nowhere else.
    Nowhere,
}

/// How a file is read ([`encoding::Reading`], as the program reads it).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Way {
    /// By GtkSourceView's loader.
    Loader,
    /// Converted from the character set a person chose: bytes it does not
    /// hold are the read's error.
    Chosen(String),
    /// Converted from the character set found for the bytes; where it
    /// does not read them all, read as the reading named says
    /// ([`encoding::after`]).
    Found(&'static str, encoding::Reading),
    /// As UTF-8, its other bytes shown as their codes.
    Shown,
}

/// What a load found of the file it read.
#[derive(Debug, Clone, Default)]
pub struct Loaded {
    /// The file's size in bytes.
    pub size: u64,
    /// The file's content type, where its file system tells one.
    pub content_type: Option<String>,
}

/// What a read moved into the document, replacing its text: the weight of
/// the text, counted as it was moved ([`Document::moved_in`]), and where
/// GtkSourceView's loader read some of it as escapes -- bytes of no
/// encoding -- the conversion fallback's error, which the read returns once
/// its text is in place: every character is read, and the person told. A
/// read the document converts itself shows such bytes as their codes and
/// keeps that as its failure ([`Document::fell_back`]).
struct Moved {
    /// The text's weight.
    weight: Weight,
    /// GtkSourceView's `CONVERSION_FALLBACK`, where escapes were read.
    fallback: Option<glib::Error>,
}

impl Moved {
    /// The read's result as its caller returns it: `value`, or the
    /// conversion fallback's error.
    fn said<T>(self, value: T) -> Result<T, glib::Error> {
        self.fallback.map_or(Ok(value), Err)
    }
}

impl Document {
    /// A new, empty document without a file, whose draft is written into
    /// the store of unsaved work in the directory `drafts`.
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

    /// A document restored from the session: its draft `draft_id`, the
    /// file it belongs to, if any, and `stamp`, that file's stamp as the
    /// session listed it with the draft (see [`Self::stamp`]): what the
    /// file was when the person last read or saved it, which the read of
    /// the draft compares the file with. A file there without one is told
    /// changed.
    #[must_use]
    pub fn restored(
        drafts: &Path,
        draft_id: &str,
        file: Option<&gio::File>,
        stamp: Option<String>,
    ) -> Self {
        let document = Self::new(drafts);
        document.imp().draft_id.replace(draft_id.to_owned());
        document.imp().source.set_location(file);
        document.imp().stamp.replace(stamp);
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

    /// The store of unsaved work the document's draft is written to.
    #[must_use]
    pub fn drafts(&self) -> atomos_drafts::Store {
        atomos_drafts::Store::in_directory(self.imp().drafts.borrow().clone())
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
            .unwrap_or_else(|| translated(messages::NEW_DOCUMENT.message()))
    }

    /// The name a save dialog suggests for the document: the name its
    /// language's metadata suggests, else its title with the suffix the
    /// metadata suggests, `.txt` without one (upstream's
    /// `_editor_document_suggest_filename`).
    #[must_use]
    pub fn suggested_name(&self) -> String {
        let (name, suffix) = self.kept_language().map_or((None, None), |language| {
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

    /// Whether the last load failed: the document holds what it held
    /// before, not the file, so it is neither edited by a person, nor saved
    /// over the file, nor drafted (#862). A conversion fallback is no such
    /// failure: every character was read, those of no encoding as escapes,
    /// and the text stays editable with the info bar saying it, as upstream.
    #[must_use]
    pub fn read_failed(&self) -> bool {
        self.imp().failure.borrow().as_ref().is_some_and(|failure| {
            !failure.matches(sourceview5::FileLoaderError::ConversionFallback)
        })
    }

    /// Whether the last load showed bytes as their codes, `\00` or `\89`:
    /// GTK's text buffer holds no NUL, and a save would write the codes in
    /// their place, so the document is read-only -- its edits stopped
    /// (`Self::is_locked`) and its own file never saved over
    /// ([`Self::save`]); a copy elsewhere is asked about first (the
    /// coordinator's ruling on U+0000, 2026-12-29 20:1x).
    #[must_use]
    pub fn shows_codes(&self) -> bool {
        self.imp().failure.borrow().as_ref().is_some_and(|failure| {
            failure.matches(sourceview5::FileLoaderError::ConversionFallback)
        })
    }

    /// Whether a person's edits are stopped: while the document is read,
    /// whose end replaces the text, and after its read failed. An undo or a
    /// redo, which is no user action, is stopped then too
    /// (`imp::Document::undo`).
    fn holds_edits(&self) -> bool {
        self.loading() || self.read_failed()
    }

    /// Whether an edit now is a person's while the document holds its edits
    /// ([`Self::holds_edits`]), or on a file they may not write: the
    /// document stops it, and what they may do with a file they may not
    /// write is said over the text (a copy saved elsewhere is theirs).
    fn is_locked(&self) -> bool {
        self.imp().user_action.get()
            && (self.holds_edits() || self.read_only() || self.shows_codes())
    }

    /// When the draft the text was last read from was last changed, where
    /// it was read from one: what the restored bar names.
    #[must_use]
    pub fn draft_changed(&self) -> Option<std::time::SystemTime> {
        self.imp().draft_changed.get()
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

    /// Whether the last read was in an encoding the person chose, not one
    /// found.
    #[must_use]
    pub fn charset_chosen(&self) -> bool {
        self.imp().charset_chosen.get()
    }

    /// The encoding the document is saved in.
    #[must_use]
    pub fn encoding(&self) -> sourceview5::Encoding {
        sourceview5::Encoding::from_charset(&self.charset())
            .unwrap_or_else(sourceview5::Encoding::utf8)
    }

    /// Whether the document's character set is the one its file was last
    /// written in, rather than the one it was read in.
    #[must_use]
    pub fn charset_written(&self) -> bool {
        self.imp().charset_written.get()
    }

    /// Sets the character set as a read or a write of the file found it,
    /// told -- the properties word it as read or saved -- even where it
    /// stays the same.
    fn found_charset(&self, charset: &str, written: bool) {
        self.imp().charset_written.set(written);
        if self.charset() == charset {
            self.notify_charset();
        } else {
            self.set_charset(charset.to_owned());
        }
    }

    /// How many characters of the text, as it would be saved, the
    /// encoding it is saved in ([`Self::encoding`]) cannot hold, as the
    /// model's tables of iconv -- which GtkSourceView's saver writes
    /// through -- judge them ([`encoding::unencodable_in`]): none for an
    /// encoding that holds every character, and none for one the model
    /// does not judge -- the sets of many bytes a character, TCVN 5712,
    /// Windows-1258, and one GtkSourceView knows but does not offer --,
    /// whose save fails, the text kept, where iconv cannot write a
    /// character (M22.706's report).
    #[must_use]
    pub fn unencodable(&self) -> usize {
        encoding::find(&self.encoding().charset())
            .filter(|offered| !offered.holds_every_character())
            .and_then(|offered| encoding::unencodable_in(&self.saved_text(), &offered))
            .unwrap_or(0)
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
    /// line ends detected as a file's are; the text is unsaved. A read that
    /// fails leaves the text the document held.
    ///
    /// # Errors
    ///
    /// The error of reading.
    pub async fn load_stream(&self, stream: &gio::InputStream) -> Result<(), glib::Error> {
        self.idle()?;
        self.mark_busy();
        self.set_loading(true);
        let source = sourceview5::File::new();
        let scratch = self.scratch();
        // The loader reads the stream and ignores its location, but
        // GtkSourceView 5.16's `gtk_source_file_loader_load_finish` names its
        // profiler mark by the location's path, a critical where there is
        // none: the stream's origin is named, for that mark alone.
        let loader: sourceview5::FileLoader = glib::Object::builder()
            .property("buffer", &scratch)
            .property("file", &source)
            .property("input-stream", stream)
            .property("location", gio::File::for_path(STANDARD_INPUT))
            .build();
        let result = self.loaded_by(&loader, &scratch).await;
        if let Ok(moved) = &result {
            self.set_newline_type(loader.newline_type());
            self.set_charset(loader.encoding().charset().to_string());
            self.weigh(moved.weight, self.guessed_language(None));
            self.set_modified(self.char_count() > 0);
        }
        // The text read is held nowhere else: it is due its draft.
        self.read_ended(result.is_ok().then(|| self.char_count() > 0));
        self.unmark_busy();
        self.emit_by_name::<()>("title-changed", &[]);
        result.and_then(|moved| moved.said(()))
    }

    /// Sets the document's language as a person chose it: `None` is plain
    /// text, a choice of its own that no guess overrides. A document in the
    /// large-file mode leaves it: the person asks for the language and what
    /// it costs, as the banner's button asks.
    pub fn choose_language(&self, language: Option<&sourceview5::Language>) {
        self.imp().language_chosen.set(true);
        self.set_large_file_mode(None);
        self.imp().withheld_language.take();
        self.set_language(language);
        self.highlight_as_due();
    }

    /// Guesses the language again from the file's name and the text, where
    /// no person chose one and the large-file mode sets none aside.
    pub fn guess_language_again(&self) {
        if !self.imp().language_chosen.get() && !self.is_large() {
            self.set_language(self.guessed_language(None).as_ref());
            self.highlight_as_due();
        }
    }

    /// Why the document is shown in the large-file mode, where it is.
    #[must_use]
    pub fn large_file_mode(&self) -> Option<LargeFileMode> {
        self.imp().large_file_mode.get()
    }

    /// Sets why the document is shown in the large-file mode, told where it
    /// changed.
    fn set_large_file_mode(&self, mode: Option<LargeFileMode>) {
        if self.imp().large_file_mode.replace(mode) != mode {
            self.notify_large_file();
        }
    }

    /// Whether the document is shown in the large-file mode.
    fn is_large(&self) -> bool {
        self.large_file_mode().is_some()
    }

    /// The document's language, or the one the large-file mode set aside:
    /// the language the session remembers and a save suggests a name by.
    fn kept_language(&self) -> Option<sourceview5::Language> {
        self.imp()
            .withheld_language
            .borrow()
            .clone()
            .or_else(|| self.language())
    }

    /// Leaves the large-file mode, as a person asks who wants the document
    /// highlighted anyway: the language set aside is set again, and the
    /// syntax highlighted where there is one. The matching brackets are the
    /// page's to highlight, as its settings say. The next read weighs the
    /// text again.
    pub fn leave_large_file_mode(&self) {
        self.set_large_file_mode(None);
        let language = self.imp().withheld_language.take();
        self.set_language(language.or_else(|| self.language()).as_ref());
        self.highlight_as_due();
    }

    /// Weighs the text just read (measurement 0202) by its `weight` -- that
    /// of the text the read moved in, counted as it was moved
    /// ([`Self::moved_in`]), or where it moved nothing, the text's as it
    /// stands ([`Self::weight`]) -- and gives it `language`: in the
    /// large-file mode where it has [`LARGE`] characters or more, or a line
    /// of more than [`LONG_LINE`]. In the mode `language` is
    /// set aside rather than given -- a document without a language before
    /// the read is never given one, so that no context engine is made for
    /// its text --, for GtkSourceView's context engine analyses the text of
    /// a buffer with a language whether its syntax is highlighted or not --
    /// the 0202's long lines cost as much with the highlighting off --, and
    /// its matching brackets are not highlighted; out of it, the language
    /// is given.
    fn weigh(&self, weight: Weight, language: Option<sourceview5::Language>) {
        let imp = self.imp();
        let mode = mode_of(weight);
        if mode.is_some() {
            imp.withheld_language.replace(language);
            self.set_language(None::<&sourceview5::Language>);
            self.set_highlight_matching_brackets(false);
        } else {
            imp.withheld_language.take();
            self.set_language(language.as_ref());
        }
        self.set_large_file_mode(mode);
        self.highlight_as_due();
    }

    /// The weight of the text as it stands, read a slice at a time, so that
    /// no copy of the whole text is made: a slice may end between the two
    /// characters of `\r\n`, which the weight then counts as two line ends
    /// around an empty line, no longer than any, and so weighs the same.
    fn weight(&self) -> Weight {
        let mut weight = Weight::default();
        let mut start = self.start_iter();
        while !start.is_end() {
            let mut end = start;
            end.forward_chars(i32::try_from(SLICE).unwrap_or(i32::MAX));
            weight.add(&self.text(&start, &end, true));
            start = end;
        }
        weight
    }

    /// Highlights the syntax where the document has a language and is not
    /// in the large-file mode.
    fn highlight_as_due(&self) {
        self.set_highlight_syntax(self.language().is_some() && !self.is_large());
    }

    /// The language a person chose, for the session to remember: plain text
    /// or a language's identifier; `None` where none was chosen.
    #[must_use]
    pub fn language_choice(&self) -> Option<SessionLanguage> {
        if !self.imp().language_chosen.get() {
            return None;
        }
        Some(match self.kept_language() {
            Some(language) => match language.id().parse() {
                Ok(id) => SessionLanguage::Id(id),
                Err(_) => return None,
            },
            None => SessionLanguage::Plain,
        })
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
    /// moves its text in, nor a save write text half moved. Upstream's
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
    pub async fn load(
        &self,
        consent: Consent,
        syntax: Option<&SessionLanguage>,
    ) -> Result<Loaded, glib::Error> {
        self.load_in(consent, syntax, None).await
    }

    /// Reads the document: from its draft where one exists, else from its
    /// file, in `charset` where a person chose one, else in the encoding
    /// its bytes are found in (`read_file`); else leaves it as it is -- empty, or with
    /// what a person typed while it was read, which is then modified and
    /// due its draft. So is the part an earlier read in part took in, where
    /// this one finds its draft and its file gone -- Retry, say: held
    /// nowhere else, it is kept, and is the document's remnant (see
    /// [`Self::remnant`]) until it is saved or read from its file: the
    /// person is told that the file could be read only in part and is
    /// gone, over the text, in the question at closing, and again where
    /// the draft is read back -- a remnant's draft restores a remnant, the
    /// session marking the document so. `syntax` is the language a person
    /// chose for it before, which the session remembers.
    ///
    /// # Errors
    ///
    /// The error of reading, which the document also keeps (see
    /// [`Self::failure`]).
    pub async fn load_in(
        &self,
        consent: Consent,
        syntax: Option<&SessionLanguage>,
        charset: Option<&str>,
    ) -> Result<Loaded, glib::Error> {
        // A busy document refuses any read, before the consent is looked
        // at: a read runs.
        self.idle()?;
        consent.spend(self)?;
        // The text an earlier read that failed left, which this read may
        // find nothing to replace.
        let part = self.read_failed() && self.char_count() > 0;
        self.mark_busy();
        self.set_loading(true);
        self.clear_failure();
        self.clear_refusal();
        let read = self.read(syntax, charset).await;
        // Text a read of nothing leaves, held nowhere else, is due its
        // draft, as standard input's is.
        let unwritten = read
            .as_ref()
            .is_ok_and(|(_, origin, _)| self.held_nowhere_else(*origin));
        let remnant = match &read {
            // The draft holds what it was written from: a remnant's draft
            // is read back as one; a read that failed changed nothing.
            Ok((_, Origin::Draft, _)) | Err(_) => self.remnant(),
            Ok((_, Origin::Nowhere, _)) => (part || self.remnant()) && unwritten,
            Ok((_, Origin::File, _)) => false,
        };
        let replaced = read.is_ok();
        let result = read.and_then(|(loaded, _, moved)| match moved {
            Some(moved) => moved.said(loaded),
            None => Ok(loaded),
        });
        if let Err(error) = &result {
            self.track(error);
        }
        self.set_remnant(remnant);
        // A read that failed leaves whether the text is due its draft as
        // it was.
        self.read_ended(replaced.then_some(unwritten));
        self.unmark_busy();
        result
    }

    /// Reads the document again from its file, in `charset` where given,
    /// else in the encoding found as [`Self::load`] finds it; its changes
    /// and its draft are set aside, which only a [`Consent`] allows: the
    /// person's answer, or a text that has nothing to lose -- given for
    /// this document, and still so.
    ///
    /// # Errors
    ///
    /// The error of reading, or one that says the consent does not allow
    /// it, the text left as it is.
    pub async fn reload(
        &self,
        consent: Consent,
        charset: Option<&str>,
    ) -> Result<Loaded, glib::Error> {
        self.idle()?;
        consent.spend(self)?;
        let Some(file) = self.file() else {
            return Ok(Loaded::default());
        };
        self.mark_busy();
        self.set_loading(true);
        self.clear_failure();
        self.clear_refusal();
        let cursor = self.iter_at_mark(&self.get_insert());
        let (line, offset) = (cursor.line(), cursor.line_offset());
        let read = self.read_file(&file, charset).await;
        if let Ok((_, moved)) = &read {
            self.set_modified(false);
            self.set_was_restored(false);
            self.set_remnant(false);
            self.restore_cursor(line, offset);
            self.discard_draft(Ending::Superseded(Newer::File(file.uri().into())));
            let language = self
                .imp()
                .withheld_language
                .take()
                .or_else(|| self.language());
            self.weigh(moved.weight, language);
        }
        let replaced = read.is_ok();
        let result = read.and_then(|(loaded, moved)| moved.said(loaded));
        if let Err(error) = &result {
            self.track(error);
        }
        self.read_ended(replaced.then_some(false));
        self.unmark_busy();
        result
    }

    /// The reading of [`Self::load`], where its text came from, and what it
    /// moved in, where it moved any. A text held nowhere else
    /// ([`Self::held_nowhere_else`]) is modified; one of a file is not, and
    /// a draft's is. An error is a read that left the text as it was.
    async fn read(
        &self,
        syntax: Option<&SessionLanguage>,
        charset: Option<&str>,
    ) -> Result<(Loaded, Origin, Option<Moved>), glib::Error> {
        let draft = crate::drafts::read(self.drafts(), self.draft_id()).await?;
        let (loaded, origin, moved) = if let Some((text, changed)) = draft {
            let moved = self.read_draft(text).await?;
            self.imp().draft_changed.set(Some(changed));
            self.set_was_restored(true);
            self.set_modified(true);
            (Loaded::default(), Origin::Draft, Some(moved))
        } else if let Some(file) = self.file() {
            match self.read_file(&file, charset).await {
                Ok((loaded, moved)) => (loaded, Origin::File, Some(moved)),
                Err(error) if error.matches(gio::IOErrorEnum::NotFound) => {
                    // A file named on the command line that is not there
                    // yet: the document is its first text (upstream).
                    self.set_read_only(false);
                    (Loaded::default(), Origin::Nowhere, None)
                }
                Err(error) => return Err(error),
            }
        } else {
            (Loaded::default(), Origin::Nowhere, None)
        };
        let start = self.start_iter();
        self.imp().quiet.set(true);
        self.select_range(&start, &start);
        self.imp().quiet.set(false);
        if origin != Origin::Draft {
            self.set_modified(self.held_nowhere_else(origin));
        }
        // The language is decided anew, and given once the text is weighed:
        // none an earlier read set aside.
        let manager = sourceview5::LanguageManager::default();
        let language = match syntax {
            Some(SessionLanguage::Plain) => {
                self.imp().language_chosen.set(true);
                None
            }
            Some(SessionLanguage::Id(id)) if let Some(language) = manager.language(id.as_str()) => {
                self.imp().language_chosen.set(true);
                Some(language)
            }
            _ => self.guessed_language(loaded.content_type.as_deref()),
        };
        // A read that moved nothing left the text it found -- what a person
        // typed meanwhile, say --, weighed as it stands.
        let weight = moved
            .as_ref()
            .map_or_else(|| self.weight(), |moved| moved.weight);
        self.weigh(weight, language);
        Ok((loaded, origin, moved))
    }

    /// Whether the text a read of `origin` left is held nowhere else: it
    /// came from nowhere (see [`Origin::Nowhere`]), and there is some.
    fn held_nowhere_else(&self, origin: Origin) -> bool {
        origin == Origin::Nowhere && self.char_count() > 0
    }

    /// Reads the document's file -- in `charset` where given, else through
    /// its own `GtkSourceFile` -- and keeps what the file said of itself:
    /// the one way a file is read, whichever way its encoding is known.
    /// What the file said, and what the read moved in.
    async fn read_file(
        &self,
        file: &gio::File,
        charset: Option<&str>,
    ) -> Result<(Loaded, Moved), glib::Error> {
        // The administrator's address is refused before GVfs is asked
        // anything, which would ask for the administrator's password: the
        // editor edits a person's files, the system's come from its
        // configuration (the coordinator's ruling of 2026-12-28).
        if file.has_uri_scheme(ADMINISTRATOR) {
            return Err(refused(Refusal::Administrator));
        }
        let info = asked(file, QUERIED).await?;
        // Refused before a byte is read: its size is all that is known of
        // what reading and holding it would cost (measurement 0202).
        let size = info.as_ref().map_or(0, |info| {
            info.attribute_uint64(gio::FILE_ATTRIBUTE_STANDARD_SIZE)
        });
        if let Some(error) = refusal(size) {
            return Err(error);
        }
        let content_type = info
            .as_ref()
            .and_then(gio::FileInfo::content_type)
            .map(|kind| kind.to_string());
        // A file is examined, and refused where it is no regular file or
        // not text, whatever encoding is chosen for it. One of no local
        // path, one a GVfs backend reaches, is GtkSourceView's to read,
        // unexamined (M22.706's report).
        let found = match file.path() {
            Some(path) => examined(path, content_type.as_deref(), charset).await?,
            None => Way::Loader,
        };
        self.imp().charset_chosen.set(charset.is_some());
        let way = charset.map_or(found, |charset| Way::Chosen(charset.to_owned()));
        let moved = match way {
            Way::Loader => {
                let scratch = self.scratch();
                let loader = sourceview5::FileLoader::new(&scratch, &self.imp().source);
                self.set_last_resort(false);
                let moved = self.loaded_by(&loader, &scratch).await?;
                self.set_newline_type(loader.newline_type());
                self.found_charset(loader.encoding().charset().as_str(), false);
                moved
            }
            Way::Chosen(charset) => self.read_converted(file, &charset, None).await?,
            Way::Found(charset, then) => self.read_converted(file, charset, Some(then)).await?,
            Way::Shown => Moved {
                weight: self.read_shown(&file.load_contents_future().await?.0).await,
                fallback: None,
            },
        };
        // A read whole or with escapes for the bytes of no encoding (its
        // error carried in `Moved` and returned by the caller) holds the
        // file as it is now: its entity stamp is the one a save compares
        // (`Self::changed_elsewhere`), and the watch follows it.
        self.set_externally_modified(false);
        let found = info.as_ref().map_or_else(Loaded::default, |info| Loaded {
            size: u64::try_from(info.size()).unwrap_or(0),
            content_type,
        });
        self.set_read_only(info.as_ref().is_some_and(unwritable));
        self.watch(info.as_ref().and_then(stamp_of));
        Ok((found, moved))
    }

    /// Reads `file`'s bytes and converts them from `charset`: the text of
    /// [`Self::read_file`] in an encoding a person chose or the legacy set
    /// the bytes were found in, which GtkSourceView's loader cannot be told
    /// in its Rust binding (its candidates are not bound). The bytes are
    /// converted on GIO's threads, their steps dispatched at
    /// [`READ_PRIORITY`] ([`converted`]), and the text moved into the
    /// document as a loader's is ([`Self::moved_in`]). Where the encoding
    /// was found, not chosen, and does not read every byte, or the file ends
    /// inside a character, the file is read as `then` says
    /// ([`encoding::after`]): in ISO 8859-1, which reads every byte and
    /// writes it back as it was, said as the last resort
    /// (`Document::last_resort`); or with its bytes shown as their codes
    /// ([`Self::read_shown`]). A set chosen that cannot read the file is
    /// the read's error, which a read again does not mend ([`retriable`]),
    /// and leaves the text as it was. A NUL the encoding writes is shown as
    /// its code, as the loader shows it ([`encoding::nul_escaped`]). What it
    /// moved in.
    async fn read_converted(
        &self,
        file: &gio::File,
        charset: &str,
        then: Option<encoding::Reading>,
    ) -> Result<Moved, glib::Error> {
        let (bytes, _) = file.load_bytes_future().await?;
        let weight = match (converted(&bytes, charset).await, then) {
            // GLib's conversion into UTF-8 writes UTF-8 alone: read without
            // a second check, which could not fail.
            (Ok(text), _) => {
                self.set_last_resort(false);
                self.set_converted(&String::from_utf8_lossy(&text), charset)
                    .await
            }
            (Err(_), Some(encoding::Reading::Converted(last))) => {
                self.set_last_resort(true);
                self.set_converted(&encoding::latin1(&bytes), last.charset)
                    .await
            }
            (Err(_), Some(_)) => self.read_shown(&bytes).await,
            (Err(error), None) => return Err(error),
        };
        Ok(Moved {
            weight,
            fallback: None,
        })
    }

    /// Moves `text`, converted from `charset`, into the document, a NUL in
    /// it shown as its code; its weight.
    async fn set_converted(&self, text: &str, charset: &str) -> Weight {
        let shown = encoding::nul_escaped(text);
        let weight = self.set_read_text(shown.as_deref().unwrap_or(text)).await;
        self.found_charset(charset, false);
        if shown.is_some() {
            self.fell_back();
        }
        weight
    }

    /// Sets whether the file was read in the last resort, ISO 8859-1.
    fn set_last_resort(&self, last: bool) {
        if self.imp().last_resort.replace(last) != last {
            self.notify_last_resort();
        }
    }

    /// Moves `bytes` into the document as UTF-8, each byte that is no UTF-8
    /// and each NUL shown as its code ([`encoding::escaped`]): what no
    /// encoding tried reads; its weight.
    async fn read_shown(&self, bytes: &[u8]) -> Weight {
        self.set_last_resort(false);
        let weight = self.set_read_text(&encoding::escaped(bytes)).await;
        self.found_charset(encoding::UTF_8.charset, false);
        self.fell_back();
        weight
    }

    /// Keeps a conversion fallback as the read's failure, which the page
    /// says, naming the encoding and what saving does with the codes, and
    /// which keeps the document from being saved by itself
    /// ([`crate::page::autosave`]).
    fn fell_back(&self) {
        self.imp().failure.replace(Some(glib::Error::new(
            sourceview5::FileLoaderError::ConversionFallback,
            "bytes that could not be shown as characters are shown as their codes",
        )));
        self.notify_had_error();
    }

    /// Moves `text`, read whole, into the document ([`Self::moved_in`]),
    /// its line ends found by its first and the last one implicit where the
    /// buffer keeps it so; its weight, counted as it was moved.
    async fn set_read_text(&self, text: &str) -> Weight {
        let newline = newline_of(text);
        let mut rest = if self.enables_implicit_trailing_newline() {
            text.strip_suffix(newline.text()).unwrap_or(text)
        } else {
            text
        };
        let weight = self
            .moved_in(|| {
                let (slice, after) = rest.split_at(slice_end(rest));
                rest = after;
                (!slice.is_empty()).then(|| slice.to_owned())
            })
            .await;
        self.set_newline_type(newline);
        weight
    }

    /// Reads `text`, the document's draft, through a `GtkSourceFile` of its
    /// own, which leaves the document's file as it is, and what it moved in.
    /// The loader reads the text from memory and is told the draft's place
    /// in the store as its location, which it reads nothing from:
    /// GtkSourceView 5 asks a loader's location for its path as the load
    /// finishes (`gtk_source_file_loader_load_finish`), and a loader of a
    /// stream alone has none -- two GLib criticals at every draft read.
    async fn read_draft(&self, text: Vec<u8>) -> Result<Moved, glib::Error> {
        let source = sourceview5::File::new();
        let stream = gio::MemoryInputStream::from_bytes(&glib::Bytes::from_owned(text));
        let scratch = self.scratch();
        let place = gio::File::for_path(self.drafts().directory().join(self.draft_id()));
        let loader = sourceview5::FileLoader::builder()
            .buffer(&scratch)
            .file(&source)
            .input_stream(&stream)
            .location(&place)
            .build();
        let moved = self.loaded_by(&loader, &scratch).await?;
        self.set_last_resort(false);
        self.set_newline_type(loader.newline_type());
        // Taken once the draft is read: a retry of a failed read reads the
        // same draft, which shows the codes still.
        if self.imp().codes_listed.take() {
            self.fell_back();
        }
        if let Some(file) = self.file() {
            // The file as the person last read or saved it -- the stamp the
            // session listed with the draft (`Self::restored`) -- beside the
            // file now, as the watch compares them: a file changed since,
            // there where no stamp was listed or gone where one was, is told
            // as one changed while it is open, before a save writes over it.
            // The stamp kept stays the listed one, which a save that names
            // no file compares (roadmap M22.737; upstream took the file as
            // it found it).
            let kept = self.stamp();
            let info = file
                .query_info_future(
                    QUERIED,
                    gio::FileQueryInfoFlags::NONE,
                    glib::Priority::DEFAULT,
                )
                .await
                .ok();
            if let Some(info) = &info {
                self.set_read_only(unwritable(info));
            }
            let changed = info.as_ref().and_then(stamp_of) != kept;
            self.watch(kept);
            if changed {
                self.set_externally_modified(true);
            }
        }
        Ok(moved)
    }

    /// Runs `loader`, which writes into `scratch` ([`Self::scratch`]), its
    /// progress shown as the document's, and moves the text read into the
    /// document once the read has ended ([`Self::moved_in`]): a read that
    /// fails, or whose loader is cancelled, leaves the document's text as it
    /// was. A conversion
    /// fallback read every character, those of no encoding as escapes: its
    /// text is moved in, and its error kept ([`Moved`]).
    /// GtkSourceView tells the progress, and drops its callbacks, on the
    /// main thread, where the guard of the document lets it be used. The
    /// loader's steps run at [`READ_PRIORITY`].
    async fn loaded_by(
        &self,
        loader: &sourceview5::FileLoader,
        scratch: &sourceview5::Buffer,
    ) -> Result<Moved, glib::Error> {
        let document = glib::thread_guard::ThreadGuard::new(self.clone());
        let read = gio::GioFuture::new(loader, move |loader, cancellable, send| {
            loader.load_async_with_callback(
                glib::Priority::from(READ_PRIORITY),
                Some(cancellable),
                move |current, total| document.get_ref().progressed(current, total),
                move |result| send.resolve(result),
            );
        })
        .await;
        let fallback = match read {
            Ok(()) => None,
            Err(error) if error.matches(sourceview5::FileLoaderError::ConversionFallback) => {
                Some(error)
            }
            Err(error) => return Err(error),
        };
        let weight = self
            .moved_in(|| {
                let mut start = scratch.start_iter();
                let mut end = scratch.iter_at_offset(i32::try_from(SLICE).unwrap_or(i32::MAX));
                if let Some(lines) =
                    scratch.iter_at_line(i32::try_from(SLICE_LINES).unwrap_or(i32::MAX))
                    && lines < end
                {
                    end = lines;
                }
                // A line end of two characters is moved whole: no step ends
                // with half of one.
                let mut before = end;
                if end.char() == '\n' && before.backward_char() && before.char() == '\r' {
                    end.forward_char();
                }
                let slice = scratch.text(&start, &end, true);
                // Taken out as it is moved: the text is held once, not twice.
                scratch.delete(&mut start, &mut end);
                (!slice.is_empty()).then(|| slice.into())
            })
            .await;
        Ok(Moved { weight, fallback })
    }

    /// A buffer no view shows, which a read writes into before its text is
    /// moved into the document ([`Self::moved_in`]): with the document's
    /// implicit last line end, which GtkSourceView's loader takes off the
    /// text as it writes.
    fn scratch(&self) -> sourceview5::Buffer {
        let scratch = sourceview5::Buffer::new(None);
        scratch.set_implicit_trailing_newline(self.enables_implicit_trailing_newline());
        scratch
    }

    /// Replaces the document's text by the slices `next` gives, one a step
    /// of the main loop at [`READ_PRIORITY`], until it gives none: the text
    /// of a read that has ended (the desktop's rule R12.6). The window is
    /// drawn and answers between the steps, and a view lays the text out
    /// after them; a person's edit meanwhile is stopped, the document being
    /// read ([`Self::is_locked`]). As GtkSourceView's loader, the move is no
    /// step a person undoes, and leaves the text unmodified: the read's
    /// caller says whether it is. The slices are weighed as they are moved,
    /// and their weight returned for the read's caller to weigh the text by
    /// ([`Self::weigh`]): no walk over the text's lines of its own, which
    /// held the main loop once for as long as the lines were many
    /// (measurement 0483).
    async fn moved_in(&self, mut next: impl FnMut() -> Option<String>) -> Weight {
        self.begin_irreversible_action();
        let (mut start, mut end) = self.bounds();
        self.delete(&mut start, &mut end);
        let mut weight = Weight::default();
        let mut slice = next();
        while let Some(text) = slice {
            weight.add(&text);
            self.insert(&mut self.end_iter(), &text);
            slice = next();
            if slice.is_some() {
                glib::timeout_future_with_priority(
                    glib::Priority::from(READ_PRIORITY),
                    std::time::Duration::ZERO,
                )
                .await;
            }
        }
        self.end_irreversible_action();
        self.set_modified(false);
        let start = self.start_iter();
        self.select_quietly(&start, &start);
        weight
    }

    /// Saves the document to its file, or to `target` where given (and the
    /// document's file becomes `target` once it is saved there, not before,
    /// #31). A document whose read failed (see [`Self::read_failed`]) is
    /// not written over its own file (#862), and a text is not written in
    /// an encoding that cannot hold every character of it
    /// ([`Self::unencodable`]): its page asks first. Where writing is
    /// denied, the save fails with that: nothing is written as the
    /// administrator (upstream retried unasked through `GVfs`'s `admin`
    /// backend; R23.8, system changes come from the configuration).
    /// Text changed while the file is written leaves the document modified
    /// and its draft due (upstream lost it, the saver marking the text
    /// unchanged at its end). Where the page's settings say so (see
    /// [`Self::trim_trailing_whitespace`]), the blanks every line ends in
    /// are trimmed first, as a step the person may undo. Saved to its file,
    /// `target` not given, a document whose file another program changed
    /// since the document read or wrote it -- or since the person did, its
    /// draft restored ([`Self::restored`]) -- writes and edits nothing: it is
    /// marked externally modified and its save refused
    /// ([`Self::overwrite_refused`]), for the page's bar to say; a person
    /// writes over the other program's change only by naming the file as
    /// `target` (Save As). Upstream wrote over it unasked.
    ///
    /// # Errors
    ///
    /// The error of writing; a partial input error where the document's
    /// read failed and `target` is its own file;
    /// [`sourceview5::FileSaverError::ExternallyModified`] where `target` is
    /// not given and another program changed the file; where `target` is
    /// not given, the error of asking the file whether it changed (but that
    /// it is gone, or that its file system cannot be asked, see `asked`); an
    /// invalid data error where its encoding cannot hold every character.
    pub async fn save(&self, target: Option<&gio::File>) -> Result<(), glib::Error> {
        self.saved_as(target, Saving::ByHand).await
    }

    /// Saves the document to its file as [`Self::save`] does, as a save
    /// made by itself while the person may be typing: where the settings
    /// trim, every line is trimmed but those the cursor and the selection
    /// occupy, as one step to undo that moves no cursor; the byte order mark
    /// is written as it stands; and a file another program changed since
    /// it was read or
    /// written is not written over, as by a save to its file by hand, nor
    /// one that cannot be asked (gone, or out of reach), which a save by
    /// hand writes anew: the document is marked externally modified, for
    /// the info bar to ask the person, but no save by hand refused.
    ///
    /// # Errors
    ///
    /// As [`Self::save`]'s; [`sourceview5::FileSaverError::ExternallyModified`]
    /// where the file was changed by another program or cannot be asked.
    pub async fn save_automatically(&self) -> Result<(), glib::Error> {
        self.saved_as(None, Saving::Automatically).await
    }

    /// Says whether the document is written with a byte order mark, as its
    /// `.editorconfig`'s `charset` says (`utf-8-bom`, or a character set
    /// that is written without one), or `None`, where the text's own mark,
    /// where it has one, is written as it is.
    pub fn set_byte_order_mark(&self, marked: Option<bool>) {
        self.imp().byte_order_mark.set(marked);
    }

    /// Puts a byte order mark, U+FEFF, at the start of the text where
    /// `marked` and there is none, and takes it away where not and there
    /// is one, as one step to undo. GtkSourceView 5.16's loader keeps a
    /// UTF-8 file's mark as the text's first character and its saver writes
    /// it as any other, so that the mark a file is written with is the
    /// text's own (measured on a build machine, 2026-12-22).
    fn mark_byte_order(&self, marked: bool) {
        let mut start = self.start_iter();
        let mut end = start;
        let has = end.char() == BYTE_ORDER_MARK;
        end.forward_char();
        self.begin_user_action();
        match (marked, has) {
            (true, false) => self.insert(&mut start, &BYTE_ORDER_MARK.to_string()),
            (false, true) => self.delete(&mut start, &mut end),
            _ => {}
        }
        self.end_user_action();
    }

    /// The text as the settings ask before a save that writes, made as
    /// `saving` says. By hand every line is trimmed and the byte order mark
    /// put or taken; by itself every line is trimmed but those the cursor
    /// and the selection occupy, which a person may be typing on.
    fn tidy_for(&self, saving: Saving) {
        match saving {
            Saving::ByHand => {
                if self.trim_trailing_whitespace() {
                    trim_trailing_whitespace(self, None);
                }
                if let Some(marked) = self.imp().byte_order_mark.get() {
                    self.mark_byte_order(marked);
                }
            }
            Saving::Automatically if self.trim_trailing_whitespace() => {
                trim_trailing_whitespace(self, Some(self.occupied_lines()));
            }
            Saving::Automatically => {}
        }
    }

    /// The one way a document is saved: [`Self::save`], made by hand or by
    /// itself as `saving` says.
    async fn saved_as(
        &self,
        target: Option<&gio::File>,
        saving: Saving,
    ) -> Result<(), glib::Error> {
        let named = target.is_some();
        let Some(target) = target.cloned().or_else(|| self.file()) else {
            return Err(glib::Error::new(
                gio::IOErrorEnum::InvalidFilename,
                "no file",
            ));
        };
        if self.read_failed() && self.file().is_some_and(|file| file.equal(&target)) {
            return Err(glib::Error::new(
                gio::IOErrorEnum::PartialInput,
                &translated(messages::OPEN_FAILED),
            ));
        }
        // A text showing bytes as their codes is never written over its own
        // file, which would lose the bytes (`Self::shows_codes`).
        if self.shows_codes() && self.file().is_some_and(|file| file.equal(&target)) {
            return Err(glib::Error::new(
                gio::IOErrorEnum::ReadOnly,
                &filled(
                    messages::BYTES_SHOWN,
                    &[&crate::encoding_dialog::name_of(&self.charset())],
                ),
            ));
        }
        self.idle()?;
        let unencodable = self.unencodable();
        if unencodable > 0 {
            return Err(glib::Error::new(
                gio::IOErrorEnum::InvalidData,
                &unencodable_said(unencodable, &self.charset()),
            ));
        }
        self.emit_by_name::<()>("save", &[]);
        self.mark_busy();
        // Saved elsewhere after its read failed, the text written is the
        // one the document held: the draft, which may hold the person's, is
        // kept, and the text stays locked, its next draft not written over
        // that one (#862).
        let failed = self.read_failed();
        // A save that names no file writes the one the document read only
        // where no other program changed it since: the person's word to
        // write over that is a file they name (Save As, whose chooser asks
        // before it replaces one). A file gone since holds no other
        // program's text: a save by hand writes it anew, as upstream, while
        // a save by itself writes nothing a person was not told of. A file
        // that cannot be asked is not written by hand, its error said, and
        // not by itself.
        let elsewhere = if named {
            Ok(Elsewhere::Unchanged)
        } else {
            self.changed_elsewhere(&target).await
        };
        let refused = match (saving, &elsewhere) {
            (_, Ok(Elsewhere::Changed)) | (Saving::Automatically, Ok(Elsewhere::Gone) | Err(_)) => {
                true
            }
            (_, Ok(Elsewhere::Unchanged)) | (Saving::ByHand, Ok(Elsewhere::Gone) | Err(_)) => false,
        };
        // Only a save neither refused nor stopped by its question of the
        // file writes, and so may leave the file other than it was.
        let writes = !refused && elsewhere.is_ok();
        // A file gone since is made anew by the write.
        let anew = matches!(elsewhere, Ok(Elsewhere::Gone));
        // A text whose read failed is written as it stands: its edits are
        // locked (`Self::is_locked`). A save that writes makes the text as
        // the settings ask (`Self::tidy_for`) once the file is known to be
        // the one it read: a save refused edits nothing.
        if writes && !failed {
            self.tidy_for(saving);
        }
        let changes = self.imp().changes.get();
        let written = if refused {
            // The info bar asks the person, whose answer no save that names
            // no file takes for them; it says a save by hand was refused.
            self.set_externally_modified(true);
            if saving == Saving::ByHand {
                self.set_overwrite_refused(true);
            }
            Err(glib::Error::new(
                sourceview5::FileSaverError::ExternallyModified,
                "the file was changed by another program",
            ))
        } else if let Err(error) = elsewhere {
            Err(error)
        } else {
            self.write_to(&target).await
        };
        if let Ok(file) = &written {
            self.set_was_restored(false);
            self.set_remnant(false);
            self.set_externally_modified(false);
            if self.imp().changes.get() == changes {
                self.imp().needs_draft.set(false);
                if !failed {
                    self.discard_draft(Ending::Superseded(Newer::File(file.uri().into())));
                }
            } else {
                // Some of the text typed since the save began may not be in
                // the file: it stays modified, and its draft due.
                self.set_modified(true);
            }
            self.found_charset(&self.charset(), true);
            if self.shows_codes() {
                // The codes are the file's text now, written by the
                // person's save: nothing is shown as codes any more.
                self.clear_failure();
            }
            let info = asked(file, WRITTEN).await.ok().flatten();
            self.set_read_only(info.as_ref().is_some_and(unwritable));
            self.watch(info.as_ref().and_then(stamp_of));
        }
        if writes
            && written.as_ref().is_err_and(|error| !wrote_nothing(error))
            && self.file().is_some_and(|file| file.equal(&target))
        {
            self.failed_on_own_file(&target, anew).await;
        }
        self.unmark_busy();
        written.map(|_| ())
    }

    /// After a write of `file`, the document's own, that failed -- made
    /// `anew` where the save found it gone: the stamp the file then has is
    /// kept and watched from where it is still the file the document wrote
    /// into ([`stamp_after_failure`]). GIO writes a file in place where it is
    /// reached through a symbolic link, has a second hard link, or lies in a
    /// folder the person may not write in, so that a write that fails part
    /// way -- a full disk -- leaves it cut, and one that makes a file anew
    /// leaves what it wrote: that is the editor's own change, and neither the
    /// next save nor the watch takes it for another program's (clarity round
    /// 68, V68-2), nor is a change told before it -- a file gone, which the
    /// write made anew -- still said. The next save writes the whole text,
    /// and a change another program makes after it is told as any. Where
    /// the stamp cannot be read, or another file stands in the place, the
    /// stamp kept before stays, the text unsaved, and the save's error is
    /// the write's.
    async fn failed_on_own_file(&self, file: &gio::File, anew: bool) {
        let before = if anew { None } else { self.stamp() };
        let now = stamp(file).await;
        if let Some(now) = stamp_after_failure(before.as_deref(), now) {
            // What the file was told before -- changed, or gone -- the
            // write has replaced, as a save that succeeds does.
            self.set_externally_modified(false);
            self.watch(Some(now));
        }
    }

    /// The lines the cursor and the selection occupy
    /// ([`editing::occupied`]).
    fn occupied_lines(&self) -> editing::Lines {
        let place = |iter: gtk::TextIter| editing::Place {
            line: usize::try_from(iter.line()).unwrap_or(0),
            column: usize::try_from(iter.line_offset()).unwrap_or(0),
        };
        editing::occupied(
            place(self.iter_at_mark(&self.get_insert())),
            place(self.iter_at_mark(&self.selection_bound())),
        )
    }

    /// What another program did to `target`, the document's file, since
    /// the document last read or wrote it: its stamp now beside the one
    /// kept then (see [`Self::stamp`]), as the watch compares them, asked
    /// now rather than when the watch's answer arrives, and as the read
    /// asks it ([`asked`], [`elsewhere`]). GtkSourceView's saver compares a
    /// modification time its loader alone keeps, which a file read in an
    /// encoding a person chose has not (`read_converted`): the stamp is
    /// kept by every read and save.
    ///
    /// # Errors
    ///
    /// The error of asking the file, but that it is not there or that its
    /// file system cannot be asked.
    async fn changed_elsewhere(&self, target: &gio::File) -> Result<Elsewhere, glib::Error> {
        let now = asked(target, STAMPED)
            .await
            .map(|info| info.as_ref().and_then(stamp_of));
        elsewhere(self.stamp().as_deref(), now)
    }

    /// Writes the text to `target` with GtkSourceView's saver, which marks
    /// the text unchanged and the document's file `target` on success:
    /// `target`, once it is written.
    async fn write_to(&self, target: &gio::File) -> Result<gio::File, glib::Error> {
        let saver = sourceview5::FileSaver::with_target(self, &self.imp().source, target);
        saver.set_encoding(Some(&self.encoding()));
        saver.set_newline_type(self.newline_type());
        // Whether another program changed the file was asked before, of a
        // save that names no file, by the stamp every read and save
        // keeps (`Self::changed_elsewhere`); one that names a file has the
        // person's word. The saver's own check is not asked: it compares a
        // modification time only its loader keeps, so it would refuse a
        // changed file the loader read and pass one read in an encoding a
        // person chose (`read_converted`). The codes a read shows for bytes it could not
        // read (`Self::read_shown`, and GtkSourceView's own fallback) are
        // written as the text shows them, which the page's bar says (as
        // upstream). A character the encoding cannot hold never reaches the
        // saver (`Self::saved_as`).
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
    /// after its read failed: its text is then not the person's, and the
    /// draft on disk, which may hold it, is kept as it is.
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
            if self.loading() || self.read_failed() {
                imp.drafting.set(false);
                return Ok(());
            }
            imp.needs_draft.set(false);
            if self.draft_due() {
                result = self.write_draft_once().await;
            } else if !self.is_draft() || self.char_count() == 0 {
                self.discard_draft(Ending::Superseded(self.newer()));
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
        // folder is made -- replaces the text as it ends, and the text then
        // is no draft: the write writes nothing, and the read's end asks the
        // draft due then (`Session::reading_changed`).
        let reads = self.imp().reads.get();
        self.emit_by_name::<()>("save", &[]);
        if self.imp().reads.get() != reads {
            return Ok(());
        }
        let contents = self.saved_text();
        crate::drafts::written(self.drafts(), self.draft_id(), contents.into_bytes()).await?;
        if self.imp().discards.get() == discards {
            self.emit_by_name::<()>("draft-written", &[]);
        } else {
            let ending = match self.imp().discarded_for.borrow().clone() {
                Some(newer) => Ending::Superseded(newer),
                // The person's answer that ended the draft, said again for
                // what the write brought back.
                None => Ending::Confirmed(Confirmation::given()),
            };
            crate::drafts::ended(self.drafts(), self.draft_id(), ending).await;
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

    /// Ends the document's draft as `ending` says, without waiting; a
    /// draft being written meanwhile is ended once written.
    pub fn discard_draft(&self, ending: Ending) {
        let imp = self.imp();
        imp.discards.set(imp.discards.get().wrapping_add(1));
        imp.discarded_for.replace(match &ending {
            Ending::Superseded(newer) => Some(newer.clone()),
            Ending::Confirmed(_) => None,
        });
        self.set_draft_failure(None);
        self.emit_by_name::<()>("draft-discarded", &[]);
        let (drafts, id) = (self.drafts(), self.draft_id());
        glib::spawn_future_local(crate::drafts::ended(drafts, id, ending));
    }

    /// What holds the document's work where its draft is no longer due:
    /// its file, or nothing where it has none and is empty.
    #[must_use]
    pub fn newer(&self) -> Newer {
        self.file()
            .map_or(Newer::Emptied, |file| Newer::File(file.uri().into()))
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

    /// Keeps `error` as the last load's.
    fn track(&self, error: &glib::Error) {
        self.imp().failure.replace(Some(error.clone()));
        self.notify_had_error();
    }

    /// Forgets the last load's error, told where there was one: the page
    /// makes the text editable again.
    fn clear_failure(&self) {
        if self.imp().failure.take().is_some() {
            self.notify_had_error();
        }
    }

    /// Ends a read: the text it read is due a draft where `unwritten` is
    /// `Some(true)`, held nowhere else, as standard input's is; `None`, a
    /// read that failed, leaves the text and its draft as they were.
    /// `loading` is notified last, so that its handlers see the state the
    /// read leaves. A person's edit during the read was stopped
    /// ([`Self::is_locked`]): the text is the read's alone.
    fn read_ended(&self, unwritten: Option<bool>) {
        if let Some(unwritten) = unwritten {
            self.imp().needs_draft.set(unwritten);
        }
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

    /// Marks the document, not read yet, as the remnant its draft holds
    /// (the session's list says so), which its read from the draft keeps.
    pub(crate) fn mark_remnant(&self) {
        self.set_remnant(true);
    }

    /// Marks the document, not read yet, as showing bytes as their codes
    /// in its draft (the session's list says so), which its read from the
    /// draft says again: the bar, autosave held, and the question before a
    /// save.
    pub(crate) fn mark_codes(&self) {
        self.imp().codes_listed.set(true);
    }

    /// Sets whether the text is a remnant, told where it changes.
    fn set_remnant(&self, remnant: bool) {
        if self.imp().remnant.replace(remnant) != remnant {
            self.notify_remnant();
        }
    }

    /// Sets whether the file changed elsewhere since it was read; where it
    /// did not, no save was refused over it either.
    pub fn set_externally_modified(&self, modified: bool) {
        if !modified {
            self.set_overwrite_refused(false);
        }
        if self.imp().externally_modified.replace(modified) != modified {
            self.notify_externally_modified();
        }
    }

    /// Ends the refusal of a save by hand ([`Self::overwrite_refused`]) as
    /// a read begins: the refusal was of the text as it stood, which the
    /// read replaces, and a read that fails is said by the bar, not hidden
    /// by it. Whether the file changed is the read's to tell.
    fn clear_refusal(&self) {
        self.set_overwrite_refused(false);
    }

    /// Sets whether a save by hand was refused over another program's
    /// change, told where it changes.
    fn set_overwrite_refused(&self, refused: bool) {
        if self.imp().overwrite_refused.replace(refused) != refused {
            self.notify_overwrite_refused();
        }
    }

    /// Sets whether the person may not write the file.
    fn set_read_only(&self, read_only: bool) {
        if self.imp().read_only.replace(read_only) != read_only {
            self.notify_read_only();
        }
    }

    /// Watches the document's file for changes made elsewhere, from its
    /// stamp `stamp`, kept (see [`Self::stamp`]): a change is told where the
    /// stamp differs, asked without blocking (upstream asked synchronously,
    /// #9).
    fn watch(&self, stamp: Option<String>) {
        let imp = self.imp();
        let changed = *imp.stamp.borrow() != stamp;
        imp.stamp.replace(stamp);
        if changed {
            self.notify_stamp();
        }
        imp.stamp_queries.set(imp.stamp_queries.get() + 1);
        if let Some(monitor) = imp.monitor.take() {
            monitor.cancel();
        }
        // GIO has no asynchronous form of the call, and its monitor is no
        // object another thread may hand over: it is made here, for a
        // native file alone, which is a watch the kernel adds, no read.
        // GIO watches every file, polling one it has no other monitor for:
        // without a cancellable g_file_monitor_file has no error to give (it
        // asks a file's own monitor with no error to fill, and polls where
        // that fails; GLib 2.84's gio/gfile.c, g_file_monitor_file), so the
        // binding's result is a monitor on every path, and a file without
        // one would be a file not watched, as one that is not native.
        let watched = self.file().filter(gio::File::is_native).and_then(|file| {
            let monitor = file
                .monitor_file(
                    gio::FileMonitorFlags::WATCH_HARD_LINKS,
                    None::<&gio::Cancellable>,
                )
                .ok()?;
            Some((file, monitor))
        });
        let Some((file, monitor)) = watched else {
            return;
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

    /// Asks the stamp of `file`, the document's file as it was watched,
    /// and marks the document externally modified where it is not the one
    /// last read or written. A query that ends after the next read or write
    /// is ignored (upstream compared an answer with whichever entity tag it
    /// then held, #10).
    fn check_changed(&self, file: &gio::File) {
        let file = file.clone();
        let query = self.imp().stamp_queries.get();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = document)]
            self,
            async move {
                let now = stamp(&file).await;
                let imp = document.imp();
                if imp.stamp_queries.get() != query || document.busy() {
                    return;
                }
                if now != *imp.stamp.borrow() {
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
        if self.language().is_none() && !self.imp().language_chosen.get() && !self.is_large() {
            self.set_language(self.guessed_language(None).as_ref());
            self.highlight_as_due();
        }
    }

    /// The language GtkSourceView guesses from the file's name, and its
    /// content type or else the type guessed from the text's start.
    fn guessed_language(&self, content_type: Option<&str>) -> Option<sourceview5::Language> {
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
        sourceview5::LanguageManager::default().guess_language(name, Some(&guessed))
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

/// The large-file mode a text of `weight` is shown in, where any
/// (measurement 0202): [`LargeFileMode::Large`] from [`LARGE`] characters,
/// else [`LargeFileMode::LongLine`] with a line of more than [`LONG_LINE`].
fn mode_of(weight: Weight) -> Option<LargeFileMode> {
    if weight.characters() >= LARGE {
        Some(LargeFileMode::Large)
    } else if weight.longest_line() > LONG_LINE {
        Some(LargeFileMode::LongLine)
    } else {
        None
    }
}

/// Where the first slice of `text` a read moves into the document ends, in
/// bytes ([`Document::moved_in`]): after [`SLICE`] characters or
/// [`SLICE_LINES`] lines, whichever comes first, or all of `text`, and
/// never between the two characters of a line end.
fn slice_end(text: &str) -> usize {
    let characters = text
        .char_indices()
        .nth(SLICE)
        .map_or(text.len(), |(at, _)| at);
    // The lines are sought within the slice's characters alone: a search
    // over the whole rest at every step would read a text of long lines
    // once a step.
    let end = weight::end_of_lines(&text[..characters], SLICE_LINES).unwrap_or(characters);
    if text[..end].ends_with('\r') && text[end..].starts_with('\n') {
        end + 1
    } else {
        end
    }
}

/// `bytes` converted from `charset` into UTF-8 by GIO's converter, on
/// GIO's threads, the steps of their copy dispatched at [`READ_PRIORITY`]
/// ([`Document::read_converted`]).
///
/// # Errors
///
/// GIO's: the set not known; a byte that is no character of it, invalid
/// data; the bytes ending inside a character, partial input -- each a
/// conversion, unlike `glib::convert`, which leaves such a tail out
/// without a word where its count of bytes read is asked.
async fn converted(bytes: &glib::Bytes, charset: &str) -> Result<glib::Bytes, glib::Error> {
    let priority = glib::Priority::from(READ_PRIORITY);
    let converter = gio::CharsetConverter::new("UTF-8", charset)?;
    let read = gio::MemoryInputStream::from_bytes(bytes);
    let decoded = gio::ConverterInputStream::new(&read, &converter);
    let text = gio::MemoryOutputStream::new_resizable();
    text.splice_future(
        &decoded,
        gio::OutputStreamSpliceFlags::CLOSE_SOURCE | gio::OutputStreamSpliceFlags::CLOSE_TARGET,
        priority,
    )
    .await?;
    Ok(text.steal_as_bytes())
}

/// The line end `text` ends its first line with, else the line feed.
fn newline_of(text: &str) -> sourceview5::NewlineType {
    match text.find(['\r', '\n']) {
        Some(at) if text[at..].starts_with("\r\n") => sourceview5::NewlineType::CrLf,
        Some(at) if text[at..].starts_with('\r') => sourceview5::NewlineType::Cr,
        _ => sourceview5::NewlineType::Lf,
    }
}

/// What a save refused for the characters its encoding cannot hold says:
/// how many, and the encoding by its registered name.
fn unencodable_said(count: usize, charset: &str) -> String {
    let name = encoding::find(charset).map_or(charset, |offered| offered.registered);
    messages::counted(
        messages::UNENCODABLE,
        u64::try_from(count).unwrap_or(u64::MAX),
        &[&count.to_string(), name],
    )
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

/// The stamp of the file `info` tells of: its entity tag -- a local file's
/// modification time --, its size, and a local file's device and inode,
/// which tell a file another program put in its place -- written beside it
/// and moved over it, as most programs save -- whatever time and size that
/// one was given. `None` where the file system gave no entity tag (a
/// resource's): such a file is not told changed. The tag is read as an
/// attribute, for `g_file_info_get_etag` is a critical where the file
/// system leaves it out of the attributes it answers. A file written again
/// in its own inode, its time set back and its size kept, is not told
/// apart, as GIO's own tag does not tell it.
fn stamp_of(info: &gio::FileInfo) -> Option<String> {
    let etag = info.attribute_string(gio::FILE_ATTRIBUTE_ETAG_VALUE)?;
    let size = info.attribute_uint64(gio::FILE_ATTRIBUTE_STANDARD_SIZE);
    Some(if info.has_attribute(gio::FILE_ATTRIBUTE_UNIX_INODE) {
        let device = info.attribute_uint32(gio::FILE_ATTRIBUTE_UNIX_DEVICE);
        let inode = info.attribute_uint64(gio::FILE_ATTRIBUTE_UNIX_INODE);
        format!("{etag} {size} {device}:{inode}")
    } else {
        format!("{etag} {size}")
    })
}

/// Whether a write that failed with `error` wrote nothing into its file:
/// one refused before it began -- by the file's permissions, by the person
/// cancelling the administrator's password, or cancelled --, after which
/// the file is as the save found it, or as another program made it since.
/// The administrator's password may be asked for minutes: a change another
/// program makes then is no change of the editor's, and its stamp is not
/// taken ([`Document::failed_on_own_file`]).
fn wrote_nothing(error: &glib::Error) -> bool {
    error.matches(gio::IOErrorEnum::PermissionDenied)
        || error.matches(gio::IOErrorEnum::Cancelled)
        || error.matches(gio::IOErrorEnum::FailedHandled)
}

/// The identity a stamp of [`stamp_of`] tells of its file -- a local file's
/// device and inode, its last word --, `None` where it tells none: the
/// last word is then the size, which holds no colon.
fn identity(stamp: &str) -> Option<&str> {
    stamp
        .rsplit_once(' ')
        .map(|(_, last)| last)
        .filter(|last| last.contains(':'))
}

/// The stamp a document takes of its own file after a write of it failed
/// ([`Document::failed_on_own_file`]), from `before`, the file's stamp as
/// the save found it before it wrote (`None` where it was not there), and
/// `now`, its stamp asked after the failure (`None` where it cannot be read
/// or tells none): `now` where the file is still the one the document wrote
/// into -- the identity of `before` -- or where the write made it; `None`
/// where the document keeps the stamp it kept: the stamp cannot be read,
/// another file stands in the place, or neither stamp tells an identity to
/// hold the file to. What remains is another program writing into the same
/// file while the failed write runs, the window a save that succeeds has as
/// well.
fn stamp_after_failure(before: Option<&str>, now: Option<String>) -> Option<String> {
    let now = now?;
    match before {
        None => Some(now),
        Some(before) => {
            let same = identity(before).is_some_and(|before| identity(&now) == Some(before));
            same.then_some(now)
        }
    }
}

/// The stamp of `file` as it is now -- its entity tag, its size, and a
/// local file's device and inode --, `None` where it cannot be asked or
/// tells none: what a document keeps of its file as it reads or writes it
/// ([`Document::stamp`]), and the session lists with its draft.
pub async fn stamp(file: &gio::File) -> Option<String> {
    file.query_info_future(
        STAMPED,
        gio::FileQueryInfoFlags::NONE,
        glib::Priority::DEFAULT,
    )
    .await
    .ok()
    .and_then(|info| stamp_of(&info))
}

/// Asks `file` for `attributes`: the one way a file is asked before it is
/// read, or written over by a save that names no file. A file on a volume
/// not mounted is asked again once its volume is mounted. A file system
/// that cannot be asked of the file (`NotSupported`), or fails once its
/// volume was mounted, answers `None`: the file is read and written all
/// the same, nothing known of it.
///
/// # Errors
///
/// The error of mounting the file's volume, or of asking the file but as
/// said.
async fn asked(file: &gio::File, attributes: &str) -> Result<Option<gio::FileInfo>, glib::Error> {
    let mut mounted = false;
    loop {
        match file
            .query_info_future(
                attributes,
                gio::FileQueryInfoFlags::NONE,
                glib::Priority::DEFAULT,
            )
            .await
        {
            Ok(info) => return Ok(Some(info)),
            Err(error) if error.matches(gio::IOErrorEnum::NotMounted) && !mounted => {
                file.mount_enclosing_volume_future(
                    gio::MountMountFlags::NONE,
                    None::<&gio::MountOperation>,
                )
                .await?;
                mounted = true;
            }
            Err(error) if mounted || error.matches(gio::IOErrorEnum::NotSupported) => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
    }
}

/// What another program did to a file, from `kept`, its stamp when the
/// document last read or wrote it, and `now`, its stamp as it was asked
/// now ([`asked`]; `None` where it told none): changed where the stamps
/// differ, gone where it is not there and a stamp was kept. A file not
/// there of which none was kept, or that tells none where none was kept,
/// is as it was.
///
/// # Errors
///
/// `now`'s error, but that the file is not there.
fn elsewhere(
    kept: Option<&str>,
    now: Result<Option<String>, glib::Error>,
) -> Result<Elsewhere, glib::Error> {
    match now {
        Ok(now) if now.as_deref() == kept => Ok(Elsewhere::Unchanged),
        Ok(_) => Ok(Elsewhere::Changed),
        Err(error) if error.matches(gio::IOErrorEnum::NotFound) => Ok(if kept.is_some() {
            Elsewhere::Gone
        } else {
            Elsewhere::Unchanged
        }),
        Err(error) => Err(error),
    }
}

/// Trims the spaces and tabs every line of `buffer` ends in (the model's
/// [`editing::trailing_blanks`]), but the lines of `spared`, as one step to
/// undo, the last line first, so that each line keeps its place while
/// those above it are trimmed. A cursor among the blanks of its line is
/// left at the line's new end; one on a line spared stays where it is.
pub fn trim_trailing_whitespace(
    buffer: &impl IsA<gtk::TextBuffer>,
    spared: Option<editing::Lines>,
) {
    let buffer = buffer.as_ref();
    buffer.begin_user_action();
    let lines = (0..buffer.line_count())
        .rev()
        .filter(|line| {
            spared.is_none_or(|spared| !spared.contains(usize::try_from(*line).unwrap_or(0)))
        })
        .filter_map(|line| buffer.iter_at_line(line));
    for start in lines {
        let mut end = start;
        if !end.ends_line() {
            end.forward_to_line_end();
        }
        let text = buffer.text(&start, &end, true);
        if let Some(blanks) = editing::trailing_blanks(&text) {
            let mut from = start;
            from.set_line_offset(i32::try_from(blanks.start).unwrap_or(0));
            buffer.delete(&mut from, &mut end);
        }
    }
    buffer.end_user_action();
}

/// The name of `file` as it is shown.
#[must_use]
pub fn display_name(file: &gio::File) -> String {
    file.basename().map_or_else(
        || file.uri().to_string(),
        |name| glib::filename_display_name(name).to_string(),
    )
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

/// Whether `info`, a file's, says the person may not write it: its file
/// system is read-only, or the file is not writable for them. A file
/// system that tells neither is taken to allow it, the write's own error
/// saying otherwise.
fn unwritable(info: &gio::FileInfo) -> bool {
    info.boolean("filesystem::readonly")
        || (info.has_attribute(gio::FILE_ATTRIBUTE_ACCESS_CAN_WRITE)
            && !info.boolean(gio::FILE_ATTRIBUTE_ACCESS_CAN_WRITE))
}

/// The locale the person's text is written in, as POSIX names the one of
/// a character's type: `LC_ALL`, else `LC_CTYPE`, else `LANG`, the first
/// set and not empty.
fn locale() -> String {
    ["LC_ALL", "LC_CTYPE", "LANG"]
        .into_iter()
        .filter_map(std::env::var_os)
        .find(|value| !value.is_empty())
        .map_or_default(|value| value.to_string_lossy().into_owned())
}

/// How the file at `path` is read, decided by a look at it on GIO's pool
/// before it is read ([`crate::worker::examine`]): a file that is no
/// regular file, or not text, is refused; `content_type` names a file that
/// is not text in its refusal.
///
/// # Errors
///
/// A refusal ([`refused`]), or the error of the look.
async fn examined(
    path: PathBuf,
    content_type: Option<&str>,
    chosen: Option<&str>,
) -> Result<Way, glib::Error> {
    let shown = path.display().to_string();
    let looked = gio::spawn_blocking(move || crate::worker::examine(&path)).await;
    let (head, utf8) =
        match crate::worker::joined(looked).map_err(|error| io_error(&shown, &error))? {
            Examined::Other(kind) => return Err(refused(Refusal::Kind(kind))),
            Examined::Regular { head, utf8 } => (head, utf8),
        };
    let legacy = encoding::legacy(&locale());
    // UTF-16 or UTF-32 without its mark holds a NUL for every letter of
    // ASCII: chosen by the person, it is their reading of the bytes.
    let unicode_chosen = chosen
        .and_then(encoding::find)
        .is_some_and(|chosen| chosen.region == encoding::Region::Unicode);
    let sniffed = encoding::sniff(&head);
    // GtkSourceView's loader unpacks gzip, and shows what it unpacks: a
    // gzip of plain text is read, an archive packed so -- a `.tar.gz`, of
    // its own type, a subclass of gzip -- is not text (the coordinator's
    // ruling of 2026-12-28 on the review's finding 5).
    let archive = sniffed == encoding::Sniffed::Compressed
        && !content_type.is_some_and(|kind| gio::content_type_equals(kind, GZIP));
    match encoding::reading(sniffed, utf8, legacy) {
        None if unicode_chosen => Ok(Way::Loader),
        None => Err(refused(Refusal::NotText(content_type))),
        Some(_) if archive => Err(refused(Refusal::NotText(content_type))),
        Some(encoding::Reading::Loader) => Ok(Way::Loader),
        Some(encoding::Reading::Converted(found)) => {
            Ok(Way::Found(found.charset, encoding::after(sniffed)))
        }
        Some(encoding::Reading::Shown) => Ok(Way::Shown),
    }
}

/// The scheme of `GVfs`'s administrator's addresses, which the editor
/// refuses.
const ADMINISTRATOR: &str = "admin";

/// The content type of a gzip file, GIO's name of what the loader unpacks.
const GZIP: &str = "application/gzip";

/// Why a file is not read.
#[derive(Debug, Clone, Copy)]
pub enum Refusal<'a> {
    /// It is no regular file but this.
    Kind(Kind),
    /// Its bytes are not text; the content type its file system tells.
    NotText(Option<&'a str>),
    /// It is named by the administrator's address, `admin://`.
    Administrator,
}

/// The error a file is refused with before it is read, said as the person
/// reads it: a folder, a pipe, a socket or a device named as such, which
/// reading would wait on for good or read no file of; bytes that are not
/// text named by their type, which reading would show as codes, a line of
/// them each. Neither is retried: reading again finds the same
/// ([`retriable`]).
#[must_use]
pub fn refused(refusal: Refusal<'_>) -> glib::Error {
    match refusal {
        Refusal::Kind(kind) => glib::Error::new(
            gio::IOErrorEnum::NotRegularFile,
            &translated(match kind {
                Kind::Folder => messages::NOT_A_FILE_FOLDER,
                Kind::Pipe => messages::NOT_A_FILE_PIPE,
                Kind::Socket => messages::NOT_A_FILE_SOCKET,
                Kind::Device => messages::NOT_A_FILE_DEVICE,
            }),
        ),
        Refusal::NotText(content_type) => glib::Error::new(
            gio::IOErrorEnum::InvalidData,
            &filled(
                messages::NOT_TEXT,
                &[&content_type.map_or_else(
                    || translated(messages::UNKNOWN_TYPE),
                    |kind| gio::content_type_get_description(kind).to_string(),
                )],
            ),
        ),
        Refusal::Administrator => glib::Error::new(
            gio::IOErrorEnum::NotSupported,
            &translated(messages::NOT_AS_ADMINISTRATOR),
        ),
    }
}

/// Whether reading a file again may succeed where it failed with `error`:
/// not where it is too large, no regular file, not text, an address of the
/// administrator's, not in the encoding chosen for it, nor where its bytes
/// were read and shown: a read again finds the same bytes.
#[must_use]
pub fn retriable(error: &glib::Error) -> bool {
    !(error.matches(sourceview5::FileLoaderError::TooBig)
        || error.matches(gio::IOErrorEnum::PartialInput)
        || error.matches(sourceview5::FileLoaderError::ConversionFallback)
        || error.matches(gio::IOErrorEnum::NotRegularFile)
        || error.matches(gio::IOErrorEnum::IsDirectory)
        || error.matches(gio::IOErrorEnum::InvalidData)
        || error.matches(gio::IOErrorEnum::NotSupported))
}

/// `error`, of a look at the file at `path` through the standard library,
/// as the GIO error a read of it gives: a file not found as one, for the
/// read takes it as a new file; one denied as one; the rest as failed;
/// each said with the file's path, as GIO says it.
fn io_error(path: &str, error: &std::io::Error) -> glib::Error {
    let kind = match error.kind() {
        std::io::ErrorKind::NotFound => gio::IOErrorEnum::NotFound,
        std::io::ErrorKind::PermissionDenied => gio::IOErrorEnum::PermissionDenied,
        _ => gio::IOErrorEnum::Failed,
    };
    glib::Error::new(
        kind,
        &messages::filled(messages::NOT_READ, &[path, &atomos_error::said(error)]),
    )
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
    crate::worker::joined(made).map_err(crate::worker::gio_error)
}

#[cfg(test)]
mod tests {
    mod stamps {
        use super::super::{identity, stamp_after_failure, stamp_of, wrote_nothing};

        /// A file's description as GIO gives it of a local file, of
        /// `inode`, where given.
        fn described(etag: Option<&str>, inode: Option<u64>) -> gio::FileInfo {
            let info = gio::FileInfo::new();
            if let Some(etag) = etag {
                info.set_attribute_string(gio::FILE_ATTRIBUTE_ETAG_VALUE, etag);
            }
            info.set_attribute_uint64(gio::FILE_ATTRIBUTE_STANDARD_SIZE, 42);
            if let Some(inode) = inode {
                info.set_attribute_uint32(gio::FILE_ATTRIBUTE_UNIX_DEVICE, 2049);
                info.set_attribute_uint64(gio::FILE_ATTRIBUTE_UNIX_INODE, inode);
            }
            info
        }

        /// Verifies: roadmap M22.737, a file another program put in the
        /// place of a document's is told changed, whatever time and size it
        /// was given. Technique: equivalence partitioning -- the same file,
        /// another inode, a file system that tells no inode, and one that
        /// tells no entity tag. Oracle: specification -- the stamps differ
        /// where the files do, and none is made without a tag.
        #[test]
        fn a_stamp_tells_another_file_of_the_same_time_and_size() {
            let first = stamp_of(&described(Some("1765000000:0"), Some(131)));
            assert_eq!(first.as_deref(), Some("1765000000:0 42 2049:131"));
            assert_eq!(stamp_of(&described(Some("1765000000:0"), Some(131))), first);
            assert_ne!(stamp_of(&described(Some("1765000000:0"), Some(132))), first);
            assert_eq!(
                stamp_of(&described(Some("\"5f3a\""), None)).as_deref(),
                Some("\"5f3a\" 42")
            );
            assert_eq!(stamp_of(&described(None, Some(131))), None);
        }

        /// Verifies: roadmap M22.785 (clarity round 68, V68-2), the stamp a
        /// document takes of its own file after a write of it failed.
        /// Technique: decision table over the stamp before the write (one with
        /// an identity, one without, the file not there) and the stamp read
        /// after the failure (the same file cut, another file in its place, one
        /// without an identity, none). Oracle: specification of
        /// `stamp_after_failure` -- the file the document wrote into is taken
        /// as it stands, anything else leaves the stamp kept.
        #[test]
        fn a_failed_write_takes_the_stamp_of_the_file_it_wrote_into_alone() {
            let before = Some("1765000000:0 204800 2049:131");
            let cut = || Some("1765000060:5 204800 2049:131".to_owned());
            let replaced = || Some("1765000060:5 204800 2049:132".to_owned());
            assert_eq!(stamp_after_failure(before, cut()), cut());
            assert_eq!(stamp_after_failure(before, replaced()), None);
            assert_eq!(stamp_after_failure(before, None), None);
            assert_eq!(
                stamp_after_failure(before, Some("\"5f3a\" 204800".to_owned())),
                None
            );
            assert_eq!(
                stamp_after_failure(Some("\"5f3a\" 42"), Some("\"5f3b\" 42".to_owned())),
                None
            );
            // A file the failed write made: gone, or never there.
            assert_eq!(stamp_after_failure(None, cut()), cut());
            assert_eq!(stamp_after_failure(None, None), None);
        }

        /// Verifies: roadmap M22.785, the identity a failed write's stamp is
        /// held to: a stamp's device and inode, and none where it holds
        /// none, whatever its entity tag holds.
        /// Technique: equivalence partitioning over the stamps `stamp_of`
        /// writes. Oracle: specification.
        #[test]
        fn a_stamp_s_identity_is_its_device_and_inode() {
            let local = stamp_of(&described(Some("1765000000:0"), Some(131)));
            assert_eq!(local.as_deref().and_then(identity), Some("2049:131"));
            let remote = stamp_of(&described(Some("\"a:b c\""), None));
            assert_eq!(remote.as_deref().and_then(identity), None);
            assert_eq!(identity("unspaced"), None);
        }

        /// Verifies: roadmap M22.785, the failures after which no stamp is
        /// taken. Technique: equivalence partitioning -- refused before the
        /// write (permissions, the administrator's password cancelled, a
        /// cancellation) and failed as it wrote (a full disk, an error of
        /// the device). Oracle: specification of `wrote_nothing`.
        #[test]
        fn a_write_refused_before_it_began_wrote_nothing() {
            let failed = |kind| glib::Error::new(kind, "failed");
            for refused in [
                gio::IOErrorEnum::PermissionDenied,
                gio::IOErrorEnum::Cancelled,
                gio::IOErrorEnum::FailedHandled,
            ] {
                assert!(wrote_nothing(&failed(refused)), "{refused:?}");
            }
            for written in [gio::IOErrorEnum::NoSpace, gio::IOErrorEnum::Failed] {
                assert!(!wrote_nothing(&failed(written)), "{written:?}");
            }
        }
    }

    mod asking {
        use super::super::{Elsewhere, STAMPED, asked, elsewhere, stamp_of};

        /// `result`'s value, the test failing with its error said whole.
        fn surely<T, E: std::error::Error>(result: Result<T, E>) -> T {
            result.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        }

        /// An error of GIO's of `kind`.
        fn failed(kind: gio::IOErrorEnum) -> glib::Error {
            glib::Error::new(kind, "failed")
        }

        /// Verifies: review of editorsaveguard, finding 1 -- a file whose
        /// file system cannot be asked of it is read without a stamp, and
        /// saved as one unchanged; a file of a stamp asked so is changed.
        /// Technique: a file of a scheme GIO has no backend for, whose
        /// asking answers `NotSupported`, as the read meets it. Oracle:
        /// specification -- the asking answers no description, not an
        /// error, and the answer is compared with the stamp kept.
        #[test]
        fn a_file_system_that_cannot_be_asked_answers_no_stamp() {
            let file = gio::File::for_uri("atomos-nowhere:///notes.txt");
            let answer = glib::MainContext::new().block_on(asked(&file, STAMPED));
            assert!(matches!(answer, Ok(None)), "the asking answered {answer:?}");
            let now = answer.map(|info| info.as_ref().and_then(stamp_of));
            assert!(matches!(
                elsewhere(None, now.clone()),
                Ok(Elsewhere::Unchanged)
            ));
            assert!(matches!(
                elsewhere(Some("1765000000:0 42 2049:131"), now),
                Ok(Elsewhere::Changed)
            ));
        }

        /// Verifies: roadmap M22.737, what another program did to a file
        /// from the stamp kept of it and the file asked now. Technique:
        /// decision table over the stamp kept (one, none) and the answer
        /// (the same stamp, another, none, not there, another error).
        /// Oracle: specification of `Document::save`.
        #[test]
        fn a_file_is_unchanged_changed_or_gone_as_its_stamps_say() {
            let kept = Some("1765000000:0 42 2049:131");
            let same = || Ok(kept.map(str::to_owned));
            assert!(matches!(elsewhere(kept, same()), Ok(Elsewhere::Unchanged)));
            assert!(matches!(
                elsewhere(kept, Ok(Some("1765000001:0 42 2049:131".to_owned()))),
                Ok(Elsewhere::Changed)
            ));
            assert!(matches!(elsewhere(None, same()), Ok(Elsewhere::Changed)));
            assert!(matches!(
                elsewhere(kept, Err(failed(gio::IOErrorEnum::NotFound))),
                Ok(Elsewhere::Gone)
            ));
            assert!(matches!(
                elsewhere(None, Err(failed(gio::IOErrorEnum::NotFound))),
                Ok(Elsewhere::Unchanged)
            ));
            let refused = elsewhere(kept, Err(failed(gio::IOErrorEnum::PermissionDenied)));
            assert!(
                refused
                    .as_ref()
                    .is_err_and(|error| error.matches(gio::IOErrorEnum::PermissionDenied)),
                "{refused:?}"
            );
        }

        /// A local file is asked with its identity, and one not there is
        /// said so, which the save reads as gone. Technique: a file made and
        /// asked, then removed and asked. Oracle: GIO's local backend.
        #[test]
        fn a_local_file_is_asked_with_its_inode_and_one_not_there_is_not_found() {
            let scratch = surely(tempfile::tempdir());
            let path = scratch.path().join("notes.txt");
            surely(std::fs::write(&path, b"text\n"));
            let file = gio::File::for_path(&path);
            let context = glib::MainContext::new();
            let info = surely(context.block_on(asked(&file, STAMPED)));
            let stamp = info.as_ref().and_then(stamp_of);
            // The entity tag, the size, and the device and inode.
            let parts = stamp.as_deref().map(|stamp| stamp.split(' ').count());
            assert_eq!(parts, Some(3), "{stamp:?}");
            assert_eq!(context.block_on(super::super::stamp(&file)), stamp);
            surely(std::fs::remove_file(&path));
            let gone = context.block_on(asked(&file, STAMPED));
            assert!(
                gone.as_ref()
                    .is_err_and(|error| error.matches(gio::IOErrorEnum::NotFound)),
                "{gone:?}"
            );
            assert_eq!(context.block_on(super::super::stamp(&file)), None);
        }
    }

    mod refusals {
        use super::super::{Refusal, io_error, refused};

        /// Bytes that are not text of a file no type is known for are said so
        /// in the port's words.
        #[test]
        fn a_file_of_no_known_type_is_refused_as_of_an_unknown_type() {
            let error = refused(Refusal::NotText(None));
            assert!(error.matches(gio::IOErrorEnum::InvalidData));
            assert_eq!(error.message(), "This file is not text (unknown type)");
        }

        /// A look at a file that fails is the GIO error a read gives: a file
        /// gone as not found, which a read takes as new; any other failure as
        /// failed; each with the file's path and the system's words.
        #[test]
        fn a_look_that_fails_is_the_error_a_read_gives() {
            let gone = io_error(
                "/gone.txt",
                &std::io::Error::from(std::io::ErrorKind::NotFound),
            );
            assert!(gone.matches(gio::IOErrorEnum::NotFound));
            assert!(
                gone.message()
                    .starts_with("\u{201c}/gone.txt\u{201d} could not be read: "),
                "{}",
                gone.message()
            );
            let looped = io_error("/loop.txt", &std::io::Error::from_raw_os_error(40));
            assert!(looped.matches(gio::IOErrorEnum::Failed));
        }
    }
}
