// SPDX-License-Identifier: GPL-3.0-or-later

//! The draft in the store of unsaved work (`src/drafting.rs`, the
//! rulebook's R22.13): a document kept and read back the same, each page
//! written once and gone once no page is it, the record and the pages one
//! version, a broken draft refused whole, and a draft ended. The worker is
//! driven as the window drives it, its answers awaited on a main context
//! of the test's. A page is decoded by a stand-in of the decode helper
//! ([`Grey`]): the helper's own decoding of a scanner's pages is held by
//! its tests (`atomos-picture-loader`'s `tests/scanned.rs`).

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use atomos_document_scanner::drafting::{self, DOCUMENT, Drafted, Drafts, Error, Kept};
use atomos_document_scanner_model::draft;
use atomos_document_scanner_model::page::{CropChoice, Page, Scan};
use atomos_document_scanner_model::pixels::{
    Colour, Decoded, Decoder, Format, Helper, Pixels, Rotation, Undecodable,
};
use atomos_drafts::{Confirmation, Content, Ending, INDEX, Newer, Store, Version};
use atomos_quantity_notation::paper::Paper;

/// The samples of a test's page of `width` by `height`, one grey sample a
/// pixel.
fn samples(width: u32, height: u32) -> Vec<u8> {
    (0..width * height)
        .map(|sample| u8::try_from(sample % 251).unwrap_or(0))
        .collect()
}

/// The stand-in of the decode helper: a PNG is the test's page of the size
/// its header says ([`samples`]), anything else none.
struct Grey;

impl Decoder for Grey {
    fn decoded(&self, _media: &str, bytes: &[u8]) -> Result<Decoded, Undecodable> {
        let word = |at: usize| {
            bytes
                .get(at..at + 4)
                .and_then(|four| four.try_into().ok())
                .map(u32::from_be_bytes)
        };
        match (bytes.starts_with(b"\x89PNG"), word(16), word(20)) {
            (true, Some(width), Some(height)) => Ok(Decoded::stored(Pixels {
                width,
                height,
                colour: Colour::Grey,
                samples: samples(width, height),
            })),
            _ => Err(Undecodable::Mislabelled {
                format: Format::Png,
            }),
        }
    }
}

/// The draft in `store` read back, its pages decoded by [`Grey`].
fn restored(store: &Store) -> Result<Vec<(Drafted, Pixels)>, Error> {
    drafting::restored(store, &Grey)
}

/// The pages of `read`, each with its part, without their pictures.
fn without_pictures(read: Vec<(Drafted, Pixels)>) -> Vec<Drafted> {
    read.into_iter().map(|(drafted, _)| drafted).collect()
}

/// A PNG page of `width` by `height` grey pixels, scanned at `resolution`.
fn page(width: u32, height: u32, resolution: u32) -> Page {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, width, height);
    encoder.set_color(png::ColorType::Grayscale);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder
        .write_header()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    writer
        .write_image_data(&samples(width, height))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    writer
        .finish()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (scan, _) = Scan::taken(&Grey, "image/png", bytes, resolution)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Page::new(scan)
}

/// A directory of the test's own, and a store in it.
fn directory() -> (tempfile::TempDir, Store) {
    let directory =
        tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let store = Store::in_directory(directory.path().join("drafts"));
    (directory, store)
}

/// The names in `directory`, sorted.
fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// Panics with what `result` failed with.
fn kept<T>(result: Result<T, Error>) -> T {
    result.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Two pages, the second turned and cropped to A5.
fn a_turned_pair() -> Vec<Page> {
    let mut turned = page(40, 60, 150);
    turned.rotate_right();
    let a5 = Paper::named("iso_a5_148x210mm").unwrap_or_else(|| panic!("A5 is in the catalogue"));
    turned.set_crop(CropChoice::Paper(a5));
    vec![page(20, 30, 300), turned]
}

/// The document's draft's directory in `store`.
fn document(store: &Store) -> std::path::PathBuf {
    store.directory().join(DOCUMENT)
}

/// The pages of `drafted`.
fn pages_drafted(drafted: Vec<Drafted>) -> Vec<Page> {
    drafted.into_iter().map(|(page, _)| page).collect()
}

/// Verifies: R22.13. Technique: state transition -- kept, read back.
/// Oracle: invariant -- the pages read back are the pages kept, turned
/// and cropped as they were, in one record and a part each, each with its
/// picture for the screen from its one decode: the samples the stand-in
/// decoder makes of the page's size.
#[test]
fn a_document_kept_is_read_back_the_same() {
    let (_directory, store) = directory();
    let pages = a_turned_pair();
    let mut written = Vec::new();
    kept(drafting::keep(&store, &pages, &mut written));
    assert_eq!(pages_drafted(written.clone()), pages);
    let read = kept(restored(&store));
    for ((page, _), preview) in &read {
        let header = page.scan().header();
        assert_eq!(
            (preview.width, preview.height),
            (header.width, header.height)
        );
        assert_eq!(preview.samples, samples(header.width, header.height));
    }
    let restored = without_pictures(read);
    assert_eq!(restored, written);
    assert_eq!(
        restored.get(1).map(|(page, _)| page.rotation()),
        Some(Rotation::Right)
    );
    // The index, the record and two pages.
    assert_eq!(names(&document(&store)), ["1", "2", "3", INDEX]);
}

/// Verifies: R22.13. Technique: partition. Oracle: specification -- the
/// store's directories and files are the person's alone.
#[test]
fn the_draft_is_the_persons_alone() {
    let (_directory, store) = directory();
    kept(drafting::keep(&store, &a_turned_pair(), &mut Vec::new()));
    let mode = |path: &Path| {
        fs::metadata(path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode(store.directory()), 0o700);
    assert_eq!(mode(&document(&store)), 0o700);
    assert_eq!(mode(&document(&store).join(INDEX)), 0o600);
    assert_eq!(mode(&document(&store).join("2")), 0o600);
}

/// Verifies: R22.13 (a page the index names is never replaced in place).
/// Technique: state transition -- a page turned, a page deleted, a page
/// added. Oracle: invariant -- a page kept is the very file it was, the
/// record a new part each time, and the page no page is any more gone.
#[test]
fn a_page_written_before_is_never_written_again() {
    let (_directory, store) = directory();
    let mut pages = a_turned_pair();
    let mut written = Vec::new();
    kept(drafting::keep(&store, &pages, &mut written));
    let inode = |name: &str| {
        fs::metadata(document(&store).join(name))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .ino()
    };
    let second_page = inode("3");
    // The second page turned: only the record is new.
    if let Some(page) = pages.get_mut(1) {
        page.rotate_right();
    }
    kept(drafting::keep(&store, &pages, &mut written));
    assert_eq!(names(&document(&store)), ["2", "3", "4", INDEX]);
    assert_eq!(inode("3"), second_page);
    // The first page deleted and a new one scanned.
    pages.remove(0);
    pages.push(page(10, 10, 75));
    kept(drafting::keep(&store, &pages, &mut written));
    assert_eq!(names(&document(&store)), ["3", "5", "6", INDEX]);
    assert_eq!(inode("3"), second_page);
    assert_eq!(
        pages_drafted(without_pictures(kept(restored(&store)))),
        pages
    );
}

/// Verifies: R22.13. Technique: partition -- no store, no draft. Oracle:
/// specification -- nothing read back.
#[test]
fn no_draft_reads_back_as_no_pages() {
    let (_directory, store) = directory();
    assert_eq!(kept(restored(&store)).len(), 0);
    kept(drafting::keep(&store, &[], &mut Vec::new()));
    assert_eq!(kept(restored(&store)).len(), 0);
}

/// Verifies: R22.13. Technique: equivalence partitioning -- a record that
/// is no record, none at all, one of another number of pages than the
/// draft holds, a page that is no picture. Oracle: specification -- each
/// refused whole, as itself.
#[test]
fn a_broken_draft_is_refused_whole() {
    let (_directory, store) = directory();
    let name = DOCUMENT
        .parse()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let label = |word: &str| {
        word.parse()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let picture = a_turned_pair().remove(0);
    let one_page = draft::write(&[draft::Entry::of(&picture)]);
    let write = |version: &Version<'_>| {
        store
            .write(&name, version)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    };
    write(&Version::new().with(label(draft::RECORD), Content::New(b"not a draft\n")));
    assert!(matches!(
        restored(&store),
        Err(Error::Record(draft::Error::Header))
    ));
    write(&Version::new().with(label(draft::PAGE), Content::New(picture.scan().bytes())));
    assert!(matches!(restored(&store), Err(Error::NoRecord)));
    write(&Version::new().with(label(draft::RECORD), Content::New(one_page.as_bytes())));
    assert!(matches!(
        restored(&store),
        Err(Error::Pages {
            record: 1,
            pages: 0
        })
    ));
    write(
        &Version::new()
            .with(label(draft::RECORD), Content::New(one_page.as_bytes()))
            .with(label(draft::PAGE), Content::New(b"no picture")),
    );
    let refused = restored(&store);
    assert!(matches!(&refused, Err(Error::Page { .. })), "{refused:?}");
    fs::write(document(&store).join(INDEX), b"no index")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(matches!(restored(&store), Err(Error::Store(_))));
}

/// Verifies: R22.13. Technique: partition -- a store that cannot be
/// written, a document of more pages than a record holds. Oracle:
/// specification -- each said, nothing kept, and no page taken as kept
/// after.
#[test]
fn a_draft_that_cannot_be_written_is_said() {
    let (scratch, _) = directory();
    let blocked = scratch.path().join("blocked");
    fs::write(&blocked, b"a file where the directory would be")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (_kept, store) = directory();
    let mut written = Vec::new();
    kept(drafting::keep(&store, &a_turned_pair(), &mut written));
    assert_eq!(written.len(), 2);
    let refused = drafting::keep(
        &Store::in_directory(blocked.join("drafts")),
        &a_turned_pair(),
        &mut written,
    );
    assert!(matches!(refused, Err(Error::Store(_))), "{refused:?}");
    assert_eq!(
        written.len(),
        0,
        "the pages of a refused write are taken as kept"
    );
    let many = vec![page(1, 1, 300); draft::MOST_PAGES + 1];
    let refused = drafting::keep(&store, &many, &mut written);
    assert!(
        matches!(refused, Err(Error::TooManyPages { count }) if count == draft::MOST_PAGES + 1),
        "{refused:?}"
    );
    assert_eq!(
        refused.map_or_else(|error| error.to_string(), |()| String::new()),
        "the document has 1001 pages, more than the 1000 a draft keeps"
    );
}

/// Verifies: R22.13. Technique: state transition -- ended both ways.
/// Oracle: specification -- an ended draft is gone, and none is ended at
/// once.
#[test]
fn a_draft_ended_is_gone() {
    let (_directory, store) = directory();
    kept(drafting::keep(&store, &a_turned_pair(), &mut Vec::new()));
    kept(drafting::ended(&store, Ending::Superseded(Newer::Emptied)));
    assert!(!document(&store).exists());
    kept(drafting::ended(&store, Ending::Superseded(Newer::Emptied)));
    kept(drafting::keep(&store, &a_turned_pair(), &mut Vec::new()));
    kept(drafting::ended(
        &store,
        Ending::Confirmed(Confirmation::given()),
    ));
    assert_eq!(kept(restored(&store)).len(), 0);
}

/// What `drafts` answers to keeping `pages`, awaited on `context`, as the
/// window awaits it.
fn kept_as(context: &glib::MainContext, drafts: &Drafts, pages: Vec<Page>) -> Kept {
    context
        .block_on(drafts.kept(pages))
        .unwrap_or_else(|| panic!("the worker answers"))
}

/// Whether `kept` is the answer of a keep done as asked.
fn as_asked(kept: &Kept) -> bool {
    matches!(kept, Kept::Asked)
}

/// Verifies: R22.13. Technique: scenario -- the worker asked as the window
/// asks it. Oracle: specification -- done in the order asked; what a
/// stopped write left swept as the draft is opened.
#[test]
fn the_worker_does_what_is_asked_in_order() {
    let (_directory, store) = directory();
    std::os::unix::fs::DirBuilderExt::mode(fs::DirBuilder::new().recursive(true), 0o700)
        .create(store.directory().join("unbegun"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let drafts = Drafts::in_store(store.clone());
    assert!(!store.directory().join("unbegun").exists());
    let context = glib::MainContext::new();
    let restore = || {
        context
            .block_on(drafts.restored(Arc::new(Grey)))
            .unwrap_or_else(|| panic!("the worker answers"))
    };
    let pages = |read: Vec<(Page, Pixels)>| -> Vec<Page> {
        read.into_iter().map(|(page, _)| page).collect()
    };
    assert_eq!(kept(restore()).len(), 0);
    assert!(as_asked(&kept_as(&context, &drafts, a_turned_pair())));
    let restored = pages(kept(restore()));
    assert_eq!(restored, a_turned_pair());
    // Kept again as read back: no page written again.
    assert!(as_asked(&kept_as(&context, &drafts, restored)));
    drafts.end(Ending::Superseded(Newer::Emptied));
    assert_eq!(kept(restore()).len(), 0);
    assert!(as_asked(&kept_as(&context, &drafts, a_turned_pair())));
    drafts.finish();
    assert_eq!(names(&document(&store)), ["1", "2", "3", INDEX]);
    // A worker finished answers nothing more, and finishes again at once.
    assert!(context.block_on(drafts.restored(Arc::new(Grey))).is_none());
    drafts.finish();
}

/// Verifies: R22.13. Technique: partition. Oracle: specification -- a
/// failure is said and the worker goes on.
#[test]
fn a_worker_that_cannot_keep_the_draft_says_so_and_goes_on() {
    let (directory, _) = directory();
    let blocked = directory.path().join("blocked");
    fs::write(&blocked, b"a file where the directory would be")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let drafts = Drafts::in_store(Store::in_directory(blocked.join("drafts")));
    let context = glib::MainContext::new();
    // The store's refusal is the journal's to say: the keep was asked.
    assert!(as_asked(&kept_as(&context, &drafts, a_turned_pair())));
    drafts.end(Ending::Superseded(Newer::Emptied));
    // The worker went on: it answers the next thing asked.
    let read = context
        .block_on(drafts.restored(Arc::new(Grey)))
        .unwrap_or_else(|| panic!("the worker answers"));
    assert!(matches!(read, Err(Error::Store(_))), "{read:?}");
    drafts.finish();
}

/// A decode helper that fails as a helper under load or missing fails:
/// at a path that holds no program, so that it cannot start.
fn failing_helper() -> Helper {
    Helper::new(
        Path::new("/nonexistent/atomos-picture-loader"),
        Helper::ANSWER,
    )
}

/// The files of the draft in `directory`, each with its bytes, sorted.
fn files(directory: &Path) -> Vec<(String, Vec<u8>)> {
    names(directory)
        .into_iter()
        .map(|name| {
            let bytes = fs::read(directory.join(&name))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            (name, bytes)
        })
        .collect()
}

/// Verifies: R22.13, decision 0246 as amended 2026-12-30. Technique:
/// error guessing -- a helper at a path that holds no program, then a
/// document kept and the draft ended. Oracle: specification -- a draft
/// whose reading back met a failed decode helper is held for a later
/// start: the reading back says the helper failed, the worker leaves
/// every file of the draft as it was through the keep and the ending
/// asked after it, and a later reading back by a working decoder takes
/// the draft whole.
#[test]
fn a_draft_whose_helper_failed_is_kept_as_it_is_for_a_later_start() {
    let (_directory, store) = directory();
    kept(drafting::keep(&store, &a_turned_pair(), &mut Vec::new()));
    let before = files(&document(&store));
    let failed = drafting::restored(&store, &failing_helper());
    assert!(
        failed.as_ref().is_err_and(Error::helper_failed),
        "{failed:?}"
    );
    let drafts = Drafts::in_store(store.clone());
    let context = glib::MainContext::new();
    let read = context
        .block_on(drafts.restored(Arc::new(failing_helper())))
        .unwrap_or_else(|| panic!("the worker answers"));
    assert!(read.as_ref().is_err_and(Error::helper_failed), "{read:?}");
    let answered = kept_as(&context, &drafts, vec![page(8, 8, 300)]);
    assert!(matches!(answered, Kept::Held), "{answered:?}");
    drafts.end(Ending::Superseded(Newer::Emptied));
    drafts.finish();
    assert_eq!(files(&document(&store)), before);
    assert_eq!(kept(restored(&store)).len(), 2);
}

/// A decode helper that fails, then answers: as [`failing_helper`] while
/// its state is [`Switched::FAILING`], as [`Grey`] at
/// [`Switched::ANSWERING`], and refusing every page as mislabelled at
/// [`Switched::REFUSING`].
struct Switched(AtomicU8);

impl Switched {
    const FAILING: u8 = 0;
    const ANSWERING: u8 = 1;
    const REFUSING: u8 = 2;

    /// One failing, as it begins.
    fn failing() -> Arc<Self> {
        Arc::new(Self(AtomicU8::new(Self::FAILING)))
    }

    /// Set to `state`.
    fn set(&self, state: u8) {
        self.0.store(state, Ordering::SeqCst);
    }
}

impl Decoder for Switched {
    fn decoded(&self, media: &str, bytes: &[u8]) -> Result<Decoded, Undecodable> {
        match self.0.load(Ordering::SeqCst) {
            Self::FAILING => failing_helper().decoded(media, bytes),
            Self::ANSWERING => Grey.decoded(media, bytes),
            _ => Err(Undecodable::Mislabelled {
                format: Format::Png,
            }),
        }
    }
}

/// The pages of what a keep answered, where it joined the draft held.
fn joined(kept: Option<Kept>) -> Vec<Page> {
    match kept {
        Some(Kept::Joined(earlier)) => earlier.into_iter().map(|(page, _)| page).collect(),
        other => panic!("not joined: {other:?}"),
    }
}

/// Verifies: R22.13, decision 0246 as amended 2027-01-01 (review 3's
/// decision 1, as recommended (a); the coordinator's ruling 2 of 2027-01-01).
/// Technique: state transition
/// -- a draft held by a failed decode helper, a keep while the helper
/// still fails, then a keep once it answers. Oracle: specification -- the
/// keep while it fails answers held and leaves every file of the draft
/// as it was; the keep once it answers reads the held draft back first,
/// answers its pages, which go before the document's own, and writes the
/// draft as those pages and the pages asked.
#[test]
fn a_keep_after_a_held_restore_is_written_once_the_helper_answers() {
    let (_directory, store) = directory();
    kept(drafting::keep(&store, &a_turned_pair(), &mut Vec::new()));
    let before = files(&document(&store));
    let helper = Switched::failing();
    let drafts = Drafts::in_store(store.clone());
    let context = glib::MainContext::new();
    let read = context
        .block_on(drafts.restored(helper.clone()))
        .unwrap_or_else(|| panic!("the worker answers"));
    assert!(read.as_ref().is_err_and(Error::helper_failed), "{read:?}");
    let still = context.block_on(drafts.kept(vec![page(8, 8, 300)]));
    assert!(matches!(still, Some(Kept::Held)), "{still:?}");
    assert_eq!(files(&document(&store)), before);
    helper.set(Switched::ANSWERING);
    let new = page(8, 8, 300);
    let earlier = joined(context.block_on(drafts.kept(vec![new.clone()])));
    assert_eq!(earlier, a_turned_pair());
    // The window keeps the pages joined before its own, as it then holds
    // them.
    let document = [earlier, vec![new]].concat();
    let again = kept_as(&context, &drafts, document.clone());
    assert!(as_asked(&again), "{again:?}");
    drafts.finish();
    assert_eq!(
        pages_drafted(without_pictures(kept(restored(&store)))),
        document
    );
}

/// Verifies: R22.13, decision 0246 as amended 2027-01-01 (interdiff 5's
/// decision 1, as recommended (a); the coordinator's ruling 2 of 2027-01-01).
/// Technique: state transition -- a draft held by a failed decode helper,
/// read back again on a keep by a helper that now refuses its pages, then
/// one keep more. Oracle: specification -- a draft refused is no
/// document's: the keep answers that it replaced it, so that a window
/// that said the draft's pages are kept can say they are not; the draft
/// is the pages asked alone, as a draft refused at the start is replaced
/// by the next change; and the draft is held no more, the next keep done
/// as asked.
#[test]
fn a_held_draft_refused_when_read_again_is_replaced_by_the_pages_kept() {
    let (_directory, store) = directory();
    kept(drafting::keep(&store, &a_turned_pair(), &mut Vec::new()));
    let helper = Switched::failing();
    let drafts = Drafts::in_store(store.clone());
    let context = glib::MainContext::new();
    let read = context
        .block_on(drafts.restored(helper.clone()))
        .unwrap_or_else(|| panic!("the worker answers"));
    assert!(read.as_ref().is_err_and(Error::helper_failed), "{read:?}");
    helper.set(Switched::REFUSING);
    let new = vec![page(8, 8, 300)];
    let answered = kept_as(&context, &drafts, new.clone());
    assert!(matches!(answered, Kept::Replaced), "{answered:?}");
    let next = kept_as(&context, &drafts, new.clone());
    assert!(as_asked(&next), "{next:?}");
    drafts.finish();
    assert_eq!(pages_drafted(without_pictures(kept(restored(&store)))), new);
}
