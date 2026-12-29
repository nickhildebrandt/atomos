// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-print-operation.c`, `src/editor-page.c`; ported
//! to Rust, run without blocking, the text copied when printing begins and a failure said.
//!
//! Printing a page: GTK's print dialog, and GtkSourceView's compositor
//! drawing the text with its syntax highlighted, its line numbers where the
//! page shows them, a header naming the document and a footer counting the
//! pages (GNOME Text Editor's `EditorPrintOperation`,
//! `src/editor-print-operation.c`, and `_editor_page_print`,
//! `src/editor-page.c`).
//!
//! What the port does otherwise:
//! - The print runs without blocking the main loop: GTK's operation runs
//!   asynchronously and [`print()`] awaits its end (upstream ran it and
//!   handled its result twice, once when `run` returned and once when it
//!   ended).
//! - The text is copied into a buffer of its own when printing begins,
//!   highlighted with the `printing` style, for every document: upstream
//!   printed a document without highlighting from the live buffer, so that
//!   edits made while the pages were laid out changed what was printed (#100).
//! - The header is a literal text: a `%` in a document's name is written
//!   as `%%`, which the compositor's format turns back into one, where
//!   upstream let `100%done.txt` read as a format sequence; a remote
//!   document's address is printed without its user name (#97).
//! - The text is printed in the font the page shows it in, the desktop's
//!   monospace font included; upstream printed in GtkSourceView's default
//!   font unless the person had chosen one.
//! - A failure is returned to the page, which says it in an alert dialog;
//!   upstream left a TODO and only logged it.
//! - The print settings and page setup the person last applied are kept in
//!   the program's data directory, made readable by its owner alone
//!   (upstream made it with mode 0770, #99), read and written without
//!   blocking. Every key of GTK's settings is kept, the job's own (page
//!   ranges, copies) included, as upstream keeps them (#98, kept).
//! - A preview is shown in a dialog of the program's own ([`Preview`]),
//!   drawn by GTK's print operation from the same handlers as the print;
//!   upstream left it to GTK, which hands a PDF to the program its setting
//!   `gtk-print-preview-command` names (R22.16: an app starts no other
//!   program).

mod preview;

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_gettext::Message;
use sourceview5::prelude::*;

use crate::document::Document;
use crate::messages::{self, filled, translated};
use crate::page::Page;

pub use preview::Preview;

/// The footer of every printed page, `%N` the page and `%Q` the pages.
pub const PAGE_OF_PAGES: Message = Message::new("Page %N of %Q");

/// The heading of the alert over a document printed whose print settings
/// could not be kept (new in the port).
pub const PRINT_SETTINGS_NOT_KEPT: Message = Message::new("Print settings not kept");

/// The body of that alert, `%s` why (new in the port).
pub const PRINT_SETTINGS_UNKEPT: Message =
    Message::new("The document was printed, but its print settings could not be kept: %s");

/// What the alert of a failed print says where GTK gave no reason (new in
/// the port).
pub const PRINT_NO_REASON: Message = Message::new("The printing system gave no reason");

/// The title of the print preview (new in the port: upstream left the
/// preview to another program).
pub const PRINT_PREVIEW: Message = Message::new("Print Preview");

/// The preview's button to the page before, its tooltip and name (new in
/// the port).
pub const PREVIOUS_PAGE: Message = Message::new("Previous Page");

/// The preview's button to the page after (new in the port).
pub const NEXT_PAGE: Message = Message::new("Next Page");

/// The page the preview shows, `%u` its place among the pages to be
/// printed and then their number (new in the port).
pub const PAGE_SHOWN: Message = Message::new("Page %u of %u");

/// The name of the file the print settings are kept in.
const PRINT_SETTINGS: &str = "print-settings";

/// The name of the file the page setup is kept in.
const PAGE_SETUP: &str = "page-setup";

/// The style the printed text is highlighted with
/// (`data/resources/styles/printing.xml`, in the program's resource).
const PRINTING_SCHEME: &str = "printing";

/// A print that failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// GTK's print operation failed, with the error it gave where it gave
    /// one.
    #[error("the print failed")]
    Print(#[source] Option<glib::Error>),
    /// The settings the person applied could not be kept.
    #[error("the print settings could not be kept")]
    Keep(#[source] glib::Error),
}

impl Error {
    /// The alert's heading: the document could not be printed, or its
    /// print settings were not kept.
    #[must_use]
    pub const fn heading(&self) -> Message {
        match self {
            Self::Print(_) => messages::PRINT_FAILED,
            Self::Keep(_) => PRINT_SETTINGS_NOT_KEPT,
        }
    }

    /// What the person reads of the failure under the alert's heading: why
    /// GTK could not print, in its own words with every cause, or, where it
    /// gave no reason -- no error, or one without a message -- that it gave
    /// none, in the person's language; or,
    /// where the document was printed, that its settings could not be
    /// kept, and why.
    #[must_use]
    pub fn told(&self) -> String {
        match self {
            Self::Print(Some(failure)) if !failure.message().trim().is_empty() => {
                atomos_error::said(failure)
            }
            Self::Print(_) => translated(PRINT_NO_REASON),
            Self::Keep(failure) => filled(PRINT_SETTINGS_UNKEPT, &[&atomos_error::said(failure)]),
        }
    }
}

/// What the person did with the print dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The document was handed to the printer.
    Printed,
    /// The document's pages were shown in the preview, which was closed.
    Previewed,
    /// The dialog was cancelled.
    Cancelled,
}

/// Prints `page`'s document: shows GTK's print dialog over `window`, lays
/// out and draws the pages, and keeps the settings the person applied.
///
/// # Errors
///
/// [`Error::Print`] where GTK's operation failed, [`Error::Keep`] where the
/// settings could not be written after the document was printed.
pub async fn print(window: &gtk::Window, page: &Page) -> Result<Outcome, Error> {
    run(
        &gtk::PrintOperation::new(),
        window,
        page,
        gtk::PrintOperationAction::PrintDialog,
    )
    .await
}

/// Runs `operation` for `page`'s document as `action` asks -- GTK's print
/// dialog, a preview, a print without the dialog or an export -- over
/// `window`, and keeps the settings it ends with. A preview, asked for or
/// chosen in GTK's dialog, is shown in the program's own [`Preview`].
///
/// # Errors
///
/// As [`print()`]'s.
pub async fn run(
    operation: &gtk::PrintOperation,
    window: &gtk::Window,
    page: &Page,
    action: gtk::PrintOperationAction,
) -> Result<Outcome, Error> {
    let directory = crate::application::data_directory();
    let (settings, setup) = kept(&directory).await;
    operation.set_allow_async(true);
    operation.set_print_settings(Some(&settings));
    operation.set_default_page_setup(Some(&setup));
    operation.set_job_name(&page.document().title());
    // The text is composed as printing begins, and that one compositor lays
    // out and draws every page of the print.
    operation.connect_begin_print(glib::clone!(
        #[weak]
        page,
        move |operation, _| {
            let compositor = composed(&page);
            operation.connect_paginate(glib::clone!(
                #[strong]
                compositor,
                move |operation, context| paginated(operation, context, &compositor)
            ));
            operation.connect_draw_page(move |_, context, number| {
                compositor.draw_page(context, number);
            });
        }
    ));
    // GTK's own preview would hand a PDF to another program: the pages are
    // shown in the program's dialog, which the handler's true keeps GTK's
    // from running.
    let previewed = Rc::new(Cell::new(false));
    operation.connect_preview(glib::clone!(
        #[strong]
        previewed,
        #[strong]
        window,
        move |operation, _, context, _| {
            previewed.set(true);
            Preview::new(operation, context).present(Some(&window));
            true
        }
    ));
    match finished(operation, window, action).await? {
        gtk::PrintOperationResult::Apply => {
            keep(operation, &directory, settings)
                .await
                .map_err(Error::Keep)?;
            Ok(if previewed.get() {
                Outcome::Previewed
            } else {
                Outcome::Printed
            })
        }
        // GTK's operation holds its error once it failed, and is asked for
        // it then alone.
        gtk::PrintOperationResult::Error => Err(Error::Print(operation.error())),
        _ => Ok(Outcome::Cancelled),
    }
}

/// Runs `operation` as `action` asks over `window` and waits for its end:
/// the result `run` gives where the operation ended at once, else the one
/// `done` gives.
async fn finished(
    operation: &gtk::PrintOperation,
    window: &gtk::Window,
    action: gtk::PrintOperationAction,
) -> Result<gtk::PrintOperationResult, Error> {
    let window = window.clone();
    gio::GioFuture::new(operation, move |operation, _, send| {
        let send = Rc::new(RefCell::new(Some(send)));
        operation.connect_done(glib::clone!(
            #[strong]
            send,
            move |_, result| {
                if let Some(send) = send.take() {
                    send.resolve(Ok(result));
                }
            }
        ));
        let ran = operation.run(action, Some(&window));
        // Asynchronous, the operation ends through `done`, but for one
        // case: where the print portal cannot be reached, GTK keeps the
        // error and `run` answers it without ever emitting `done` (GTK 4.18
        // `gtkprintoperation-portal.c`, `create_portal_data`).
        if !matches!(ran, Ok(gtk::PrintOperationResult::InProgress))
            && let Some(send) = send.take()
        {
            send.resolve(ran.map_err(|error| Error::Print(Some(error))));
        }
    })
    .await
}

/// Lays out the pages; once all are laid out, tells the operation how
/// many. True when done.
fn paginated(
    operation: &gtk::PrintOperation,
    context: &gtk::PrintContext,
    compositor: &sourceview5::PrintCompositor,
) -> bool {
    let done = compositor.paginate(context);
    if done {
        operation.set_n_pages(compositor.n_pages());
    }
    done
}

/// The compositor of `page` as it is now: its text copied, highlighted
/// with the printing style where the page highlights it, in the font the
/// page shows, with its header and footer.
fn composed(page: &Page) -> sourceview5::PrintCompositor {
    let document = page.document();
    let view = page.view();
    let settings = page.page_settings();
    let highlight = document.is_highlight_syntax();
    let copy = copied(&document, highlight);
    let compositor = sourceview5::PrintCompositor::builder()
        .buffer(&copy)
        .tab_width(view.tab_width())
        .highlight_syntax(highlight)
        .print_line_numbers(u32::from(view.shows_line_numbers()))
        .print_header(true)
        .print_footer(true)
        .wrap_mode(gtk::WrapMode::WordChar)
        .build();
    let font = settings.font();
    compositor.set_body_font_name(&font);
    compositor.set_line_numbers_font_name(Some(&font));
    compositor.set_header_font_name(Some(&font));
    compositor.set_footer_font_name(Some(&font));
    let header = literal(&header(&document));
    compositor.set_header_format(true, Some(&header), None, None);
    compositor.set_footer_format(true, None, None, Some(&translated(PAGE_OF_PAGES)));
    compositor
}

/// A copy of `document`'s text in a buffer of its own, in its language,
/// highlighted with the printing style where `highlight`.
fn copied(document: &Document, highlight: bool) -> sourceview5::Buffer {
    let (start, end) = document.bounds();
    let copy = sourceview5::Buffer::new(None);
    copy.set_language(document.language().as_ref());
    copy.set_highlight_syntax(highlight);
    copy.set_highlight_matching_brackets(false);
    if highlight {
        let scheme = sourceview5::StyleSchemeManager::default().scheme(PRINTING_SCHEME);
        copy.set_style_scheme(scheme.as_ref());
    }
    copy.set_text(&document.text(&start, &end, true));
    copy
}

/// The header's text: the draft's or the file's title, or a remote
/// document's address without its user name.
fn header(document: &Document) -> String {
    let title = document.title();
    match document.file() {
        None => filled(messages::DRAFT_TITLED, &[&title]),
        Some(file) if file.is_native() => filled(messages::FILE_TITLED, &[&title]),
        Some(file) => shown_address(&file.uri()),
    }
}

/// `uri` as it is printed: unescaped, and without the user name and
/// password a remote address may carry.
#[must_use]
pub fn shown_address(uri: &str) -> String {
    let address = glib::Uri::parse(uri, glib::UriFlags::NONE).map_or_else(
        |_| uri.to_owned(),
        |parsed| {
            glib::Uri::join(
                glib::UriFlags::NONE,
                Some(&parsed.scheme()),
                None,
                parsed.host().as_deref(),
                parsed.port(),
                &parsed.path(),
                parsed.query().as_deref(),
                parsed.fragment().as_deref(),
            )
            .to_string()
        },
    );
    glib::Uri::unescape_string(&address, None).map_or(address, |unescaped| unescaped.to_string())
}

/// `text` as a compositor's format that prints it as it is: every `%`
/// doubled, which the format reads as one.
#[must_use]
pub fn literal(text: &str) -> String {
    text.replace('%', "%%")
}

/// The print settings and page setup kept in `directory`, or GTK's
/// defaults where none are kept or they cannot be read.
async fn kept(directory: &Path) -> (gtk::PrintSettings, gtk::PageSetup) {
    let settings = read(&directory.join(PRINT_SETTINGS))
        .await
        .and_then(|file| gtk::PrintSettings::from_key_file(&file, None).ok())
        .unwrap_or_default();
    let setup = read(&directory.join(PAGE_SETUP))
        .await
        .and_then(|file| gtk::PageSetup::from_key_file(&file, None).ok())
        .unwrap_or_default();
    (settings, setup)
}

/// The key file at `path`, if it is there and can be read.
async fn read(path: &Path) -> Option<glib::KeyFile> {
    let (bytes, _) = gio::File::for_path(path)
        .load_contents_future()
        .await
        .ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let file = glib::KeyFile::new();
    file.load_from_data(text, glib::KeyFileFlags::NONE).ok()?;
    Some(file)
}

/// Keeps `operation`'s print settings and page setup in `directory`: the
/// print settings the person applied, which GTK's operation holds from its
/// run on, else `given`, the ones it was given.
async fn keep(
    operation: &gtk::PrintOperation,
    directory: &Path,
    given: gtk::PrintSettings,
) -> Result<(), glib::Error> {
    crate::document::private_directory(directory).await?;
    let settings = operation.print_settings().unwrap_or(given);
    let file = glib::KeyFile::new();
    settings.to_key_file(&file, None);
    write(&directory.join(PRINT_SETTINGS), &file).await?;
    let file = glib::KeyFile::new();
    operation.default_page_setup().to_key_file(&file, None);
    write(&directory.join(PAGE_SETUP), &file).await
}

/// Writes `file` to `path`, readable by its owner alone.
async fn write(path: &Path, file: &glib::KeyFile) -> Result<(), glib::Error> {
    let data = file.to_data().to_string();
    crate::worker::replaced_privately(path.to_owned(), data.into_bytes())
        .await
        .map_err(crate::worker::gio_error)
}

/// The messages printing adds to the common ones.
#[must_use]
pub(crate) fn messages() -> Vec<Message> {
    vec![
        PAGE_OF_PAGES,
        PRINT_SETTINGS_NOT_KEPT,
        PRINT_SETTINGS_UNKEPT,
        PRINT_NO_REASON,
        PRINT_PREVIEW,
        PREVIOUS_PAGE,
        NEXT_PAGE,
        PAGE_SHOWN,
    ]
}

/// What a message's placeholders stand for, for the messages of this
/// module that have any.
#[must_use]
pub(crate) fn note(message: Message) -> Option<&'static str> {
    match message {
        PAGE_OF_PAGES => Some(
            "Translators: %N is the current page number, %Q is the total\nnumber of pages (ex. Page 2 of 10)",
        ),
        PRINT_SETTINGS_UNKEPT => {
            Some("translators: %s is replaced with why the settings could not be written")
        }
        PAGE_SHOWN => Some(
            "translators: the first %u is the place of the page shown among the pages to be printed, the second %u their number",
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Error, NEXT_PAGE, PAGE_OF_PAGES, PAGE_SHOWN, PREVIOUS_PAGE, PRINT_NO_REASON, PRINT_PREVIEW,
        PRINT_SETTINGS_NOT_KEPT, PRINT_SETTINGS_UNKEPT, literal, messages, note, shown_address,
    };
    use crate::messages::{PRINT_FAILED, filled, translated};

    #[test]
    fn a_percent_sign_is_printed_as_it_is() {
        assert_eq!(literal("File: 100%done.txt"), "File: 100%%done.txt");
        assert_eq!(literal("%N%Q"), "%%N%%Q");
        assert_eq!(literal("plain"), "plain");
    }

    #[test]
    fn a_remote_address_is_printed_without_its_user() {
        assert_eq!(
            shown_address("sftp://ann:secret@example.org:2222/home/ann/a%20b.txt"),
            "sftp://example.org:2222/home/ann/a b.txt"
        );
        assert_eq!(shown_address("dav://example.org/x"), "dav://example.org/x");
    }

    #[test]
    fn an_address_that_does_not_parse_is_printed_unescaped() {
        assert_eq!(shown_address("not a uri%20here"), "not a uri here");
    }

    #[test]
    fn the_footer_names_its_placeholders_to_the_translator() {
        assert!(note(PAGE_OF_PAGES).is_some_and(|note| note.contains("%N")));
        assert!(note(PRINT_SETTINGS_UNKEPT).is_some_and(|note| note.contains("%s")));
        assert!(note(PAGE_SHOWN).is_some_and(|note| note.matches("%u").count() == 2));
        assert_eq!(note(PRINT_SETTINGS_NOT_KEPT), None);
        assert_eq!(note(PRINT_PREVIEW), None);
        assert_eq!(note(messages::DRAFT), None);
        assert_eq!(
            messages(),
            vec![
                PAGE_OF_PAGES,
                PRINT_SETTINGS_NOT_KEPT,
                PRINT_SETTINGS_UNKEPT,
                PRINT_NO_REASON,
                PRINT_PREVIEW,
                PREVIOUS_PAGE,
                NEXT_PAGE,
                PAGE_SHOWN,
            ]
        );
    }

    /// A failed print is headed as not printed, and a print whose settings
    /// could not be kept as settings not kept, its body saying it was
    /// printed: no heading contradicts its body, which says why, with every
    /// cause, and is never empty -- where GTK gave no reason, it says so.
    #[test]
    fn a_print_failure_is_headed_by_what_happened_and_says_why() {
        let refused = glib::Error::new(gio::IOErrorEnum::NotDirectory, "Not a directory");
        let failed = Error::Print(Some(refused.clone()));
        assert_eq!(failed.heading(), PRINT_FAILED);
        assert_eq!(failed.told(), atomos_error::said(&refused));
        let unexplained = Error::Print(None);
        assert_eq!(unexplained.heading(), PRINT_FAILED);
        assert_eq!(unexplained.told(), translated(PRINT_NO_REASON));
        assert_ne!(unexplained.told(), "");
        for said in ["", " \n\t"] {
            let silent = Error::Print(Some(glib::Error::new(gio::IOErrorEnum::Failed, said)));
            assert_eq!(silent.told(), translated(PRINT_NO_REASON), "{said:?}");
        }
        let unkept = Error::Keep(refused.clone());
        assert_eq!(unkept.heading(), PRINT_SETTINGS_NOT_KEPT);
        assert_eq!(
            unkept.told(),
            filled(PRINT_SETTINGS_UNKEPT, &[&atomos_error::said(&refused)])
        );
    }
}
