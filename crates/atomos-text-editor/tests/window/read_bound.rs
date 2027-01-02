// SPDX-License-Identifier: GPL-3.0-or-later

//! The bound on what a read hands a document (the desktop's rule R12.7,
//! roadmap M12.130): whatever it reads -- standard input, a gzip the loader
//! unpacks, a conversion, bytes shown as their codes, ISO 8859-1, NULs
//! shown as codes -- the text is counted against [`LARGEST`] as it is read,
//! or before it is built where it grows, and a read past it is stopped and
//! refused with what it had read, the text held before left as it was
//! (R12.6).
//!
//! The technique is boundary value analysis with injected faults: each
//! source just past the largest, or just below it where the text grows
//! past it. The oracle is the rule and `document::stopped`'s refusal.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::wait::waited;
use atomos_testkit::timeout::Timeout;
use atomos_text_editor::document::{Document, LARGEST, stopped};
use atomos_text_editor::page::Page;
use sourceview5::prelude::*;

use super::large_files::{closed_with_fresh_preferences, large_scratch};
use super::{drained, said, session, text_of, window};

/// The tests of this part.
pub(super) fn read_bound_tests() -> Vec<Test> {
    vec![
        Test::new(
            "standard_input_past_the_largest_is_stopped_as_it_is_read_and_leaves_the_text",
            standard_input_stopped,
        ),
        Test::new(
            "a_file_that_unpacks_past_the_largest_is_stopped_as_it_is_read",
            unpacked_stopped,
        ),
        Test::new(
            "a_file_whose_conversion_passes_the_largest_is_stopped_as_it_is_converted",
            converted_stopped,
        ),
        Test::new(
            "a_file_shown_as_codes_past_the_largest_is_refused_before_its_text_is_built",
            shown_codes_stopped,
        ),
        Test::new(
            "a_file_read_in_latin_1_past_the_largest_is_refused_before_its_text_is_built",
            last_resort_stopped,
        ),
        Test::new(
            "a_text_whose_nuls_shown_as_codes_pass_the_largest_is_refused_before_it_is_built",
            nul_codes_stopped,
        ),
    ]
}

/// A stream's reader of `total` bytes of text in lines of 4,096
/// characters, within the line bound, made as they are read, counting what
/// it gave.
struct Endless {
    /// The bytes it gives in all.
    total: u64,
    /// The bytes it gave.
    given: Arc<AtomicU64>,
}

impl std::io::Read for Endless {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let given = self.given.load(Ordering::SeqCst);
        let left = usize::try_from(self.total.saturating_sub(given)).unwrap_or(usize::MAX);
        let count = left.min(buffer.len());
        for (index, byte) in buffer.iter_mut().take(count).enumerate() {
            let at = given.saturating_add(u64::try_from(index).unwrap_or(u64::MAX));
            *byte = if at % 4096 == 4095 { b'\n' } else { b'a' };
        }
        self.given
            .fetch_add(u64::try_from(count).unwrap_or(u64::MAX), Ordering::SeqCst);
        Ok(count)
    }
}

/// Verifies: R12.7, R12.6. Technique: boundary, fault-injection. Oracle:
/// specification.
///
/// Standard input past [`LARGEST`] -- a stream, which tells no size -- is
/// counted as it is read and stopped once the text read passes the
/// largest: the read is refused with what it had read, and leaves the text
/// the page held before, unmodified. Counted, not timed: the stream holds
/// a mebibyte more than the largest, a hundred and twenty-eight of the
/// loader's steps of 8 KiB (R12.6), and is not read to its end.
fn standard_input_stopped() {
    let window = window();
    let document = super::page(&window).document();
    document.set_text("held before");
    document.set_modified(false);
    let given = Arc::new(AtomicU64::new(0));
    let total = LARGEST + 1024 * 1024;
    let stream = gio::ReadInputStream::new(Endless {
        total,
        given: Arc::clone(&given),
    })
    .upcast::<gio::InputStream>();
    let read = read_long(&document, move |document| async move {
        document.load_stream(&stream).await
    });
    let error = read
        .err()
        .unwrap_or_else(|| panic!("standard input past the largest was read"));
    assert!(
        error.matches(sourceview5::FileLoaderError::TooBig),
        "{}",
        said(&error)
    );
    let read = given.load(Ordering::SeqCst);
    assert!(
        read > LARGEST && read < total,
        "the read stopped at {read} bytes of {total}"
    );
    assert_eq!(
        error.message(),
        "The read was stopped after 401\u{a0}MB, more than the 400\u{a0}MB the Text Editor opens"
    );
    assert_eq!(text_of(&document), "held before");
    assert!(!document.is_modified());
    closed_with_fresh_preferences(window);
}

/// Verifies: R12.7, R12.6. Technique: boundary, fault-injection. Oracle:
/// specification.
///
/// A file whose size is far below [`LARGEST`] -- a gzip of a mebibyte more
/// than the largest, which GtkSourceView's loader unpacks as it reads --
/// passes the early refusal by its size, and is counted as it is read and
/// stopped once the text read passes the largest: the read is refused, and
/// the page's text is the one it held before.
fn unpacked_stopped() {
    let scratch = large_scratch();
    let path = scratch.path().join("huge.txt.gz");
    let total = LARGEST + 1024 * 1024;
    let packed = packed_text(total, &path);
    assert!(packed < LARGEST / 100, "the gzip is {packed} bytes");
    let window = window();
    let document = Document::for_file(&scratch.path().join("drafts"), &gio::File::for_path(&path));
    let page = Page::new(&document, &session().settings());
    window.add_page(&page, false);
    window.raise(&page);
    drained();
    let read = read_long(&document, |document| async move {
        let consent = super::pages::consented(&document);
        document.load(consent, None).await.map(|_| ())
    });
    let error = read
        .err()
        .unwrap_or_else(|| panic!("a gzip past the largest was read"));
    assert!(
        error.matches(sourceview5::FileLoaderError::TooBig),
        "{}",
        said(&error)
    );
    assert_eq!(error.message(), stopped(LARGEST + 1).message());
    assert_eq!(document.char_count(), 0);
    assert!(document.read_failed());
    closed_with_fresh_preferences(window);
}

/// Verifies: R12.7, R12.6. Technique: boundary, fault-injection. Oracle:
/// specification.
///
/// A file below [`LARGEST`] whose conversion passes it -- a third of the
/// largest and a byte more of `0x80`, the euro sign in Windows-1252, three
/// bytes in UTF-8 --, read in the set chosen for it, is counted as it
/// converts and stopped once the text passes the largest: the read is
/// refused as too big, and the page holds no text.
fn converted_stopped() {
    let scratch = large_scratch();
    let path = scratch.path().join("euros.txt");
    let third = usize::try_from(LARGEST / 3 + 1).unwrap_or(usize::MAX);
    std::fs::write(&path, vec![0x80_u8; third]).unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    let document = Document::for_file(&scratch.path().join("drafts"), &gio::File::for_path(&path));
    let page = Page::new(&document, &session().settings());
    window.add_page(&page, false);
    window.raise(&page);
    drained();
    let read = read_long(&document, |document| async move {
        let consent = super::pages::consented(&document);
        document
            .load_in(consent, None, Some("WINDOWS-1252"))
            .await
            .map(|_| ())
    });
    let error = read
        .err()
        .unwrap_or_else(|| panic!("a conversion past the largest was read"));
    assert!(
        error.matches(sourceview5::FileLoaderError::TooBig),
        "{}",
        said(&error)
    );
    assert_eq!(error.message(), stopped(LARGEST + 1).message());
    assert_eq!(document.char_count(), 0);
    assert!(document.read_failed());
    closed_with_fresh_preferences(window);
}

/// Verifies: R12.7, R12.6. Technique: boundary, fault-injection. Oracle:
/// specification.
///
/// A file a byte below [`LARGEST`], marked as UTF-8, of bytes that are no
/// UTF-8 -- each shown as its code, three bytes -- is refused once the
/// text it grows to passes the largest, counted before the text is built:
/// the refusal names the largest passed by a code's width, not the 1.2 GB
/// the codes would have made.
fn shown_codes_stopped() {
    let mut contents = b"\xef\xbb\xbf".to_vec();
    contents.resize(usize::try_from(LARGEST - 1).unwrap_or(usize::MAX), 0xff);
    grown_stopped("codes.txt", contents, None);
}

/// Verifies: R12.7, R12.6. Technique: boundary, fault-injection. Oracle:
/// specification.
///
/// A file a byte below [`LARGEST`] of bytes neither UTF-8 nor the legacy
/// set reads -- `0x81`, no character of Windows-1252 -- is read in ISO
/// 8859-1 last, each byte a letter of two bytes, and refused once the text
/// passes the largest, counted before the text is built, not as the 800 MB
/// it would have made; not said as read in the last resort.
fn last_resort_stopped() {
    let contents = vec![0x81_u8; usize::try_from(LARGEST - 1).unwrap_or(usize::MAX)];
    grown_stopped("latin.txt", contents, None);
}

/// Verifies: R12.7, R12.6. Technique: boundary, fault-injection. Oracle:
/// specification.
///
/// A file two bytes below [`LARGEST`] of NULs, read in UTF-16LE as chosen
/// for it -- half as many U+0000, each shown as its code of three bytes --
/// is refused once the text passes the largest, counted before the text is
/// built, not as the 600 MB it would have made.
fn nul_codes_stopped() {
    let contents = vec![0_u8; usize::try_from(LARGEST - 2).unwrap_or(usize::MAX)];
    grown_stopped("nuls.txt", contents, Some("UTF-16LE"));
}

/// Writes `contents` to `name`, reads it in a page in `charset` where
/// given, and asserts that the read is refused as too big, stopped just
/// past [`LARGEST`] -- by a code's width at most --, the page without text.
fn grown_stopped(name: &str, contents: Vec<u8>, charset: Option<&'static str>) {
    let scratch = large_scratch();
    let path = scratch.path().join(name);
    std::fs::write(&path, contents).unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    let document = Document::for_file(&scratch.path().join("drafts"), &gio::File::for_path(&path));
    let page = Page::new(&document, &session().settings());
    window.add_page(&page, false);
    window.raise(&page);
    drained();
    let read = read_long(&document, move |document| async move {
        let consent = super::pages::consented(&document);
        document.load_in(consent, None, charset).await.map(|_| ())
    });
    let error = read
        .err()
        .unwrap_or_else(|| panic!("a text grown past the largest was read"));
    assert!(
        error.matches(sourceview5::FileLoaderError::TooBig),
        "{}",
        said(&error)
    );
    assert_eq!(error.message(), stopped(LARGEST + 1).message());
    assert_eq!(document.char_count(), 0);
    assert_ne!(
        document.reading().map(|(step, _)| step),
        Some(atomos_text_editor_model::encoding::Step::LastResort)
    );
    closed_with_fresh_preferences(window);
}

/// Writes to `path` a gzip of `total` bytes of text in lines of 4,096, made
/// as it is packed; the gzip's size.
fn packed_text(total: u64, path: &Path) -> u64 {
    let compressor = gio::ZlibCompressor::new(gio::ZlibCompressorFormat::Gzip, 1);
    let file = gio::File::for_path(path)
        .replace(
            None,
            false,
            gio::FileCreateFlags::NONE,
            gio::Cancellable::NONE,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let stream = gio::ConverterOutputStream::new(&file, &compressor);
    let mut line = vec![b'a'; 4095];
    line.push(b'\n');
    let block = line.repeat(256);
    let mut written = 0_u64;
    while written < total {
        let left = usize::try_from(total - written).unwrap_or(usize::MAX);
        let part = &block[..left.min(block.len())];
        stream
            .write_all(part, gio::Cancellable::NONE)
            .and_then(|(_, partial)| partial.map_or(Ok(()), Err))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        written += u64::try_from(part.len()).unwrap_or(u64::MAX);
    }
    stream
        .close(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::metadata(path)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .len()
}

/// What the read `reading` starts on `document` answered, waited for
/// within a scenario's bound: reading the largest takes longer than an
/// answer's bound on a loaded machine (125 to 156 ms a mebibyte,
/// measurement 0202).
fn read_long<F: Future<Output = Result<(), glib::Error>> + 'static>(
    document: &Document,
    reading: impl FnOnce(Document) -> F,
) -> Result<(), glib::Error> {
    let answer: Rc<RefCell<Option<Result<(), glib::Error>>>> = Rc::default();
    glib::spawn_future_local({
        let answer = Rc::clone(&answer);
        let read = reading(document.clone());
        async move {
            answer.replace(Some(read.await));
        }
    });
    if let Err(missed) = waited(Timeout::Scenario, || answer.borrow().is_some()) {
        panic!("the read {}", said(&missed));
    }
    answer
        .take()
        .unwrap_or_else(|| panic!("the read gave no answer"))
}
