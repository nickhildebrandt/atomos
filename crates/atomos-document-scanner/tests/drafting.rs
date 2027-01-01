// SPDX-License-Identifier: GPL-3.0-or-later

//! The draft in the store of unsaved work (`src/drafting.rs`, the
//! rulebook's R22.13): a document kept and read back the same, each page
//! written once and gone once no page is it, the record and the pages one
//! version, a broken draft refused whole, and a draft ended. The worker is
//! driven as the window drives it, its answers awaited on a main context
//! of the test's.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use atomos_document_scanner::drafting::{self, DOCUMENT, Drafted, Drafts, Error};
use atomos_document_scanner_model::draft;
use atomos_document_scanner_model::page::{CropChoice, Page, Scan};
use atomos_document_scanner_model::pixels::Rotation;
use atomos_drafts::{Confirmation, Content, Ending, INDEX, Newer, Store, Version};
use atomos_quantity_notation::paper::Paper;

/// A PNG page of `width` by `height` grey pixels, scanned at `resolution`.
fn page(width: u32, height: u32, resolution: u32) -> Page {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, width, height);
    encoder.set_color(png::ColorType::Grayscale);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder
        .write_header()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let samples: Vec<u8> = (0..width * height)
        .map(|sample| u8::try_from(sample % 251).unwrap_or(0))
        .collect();
    writer
        .write_image_data(&samples)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    writer
        .finish()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let scan = Scan::new("image/png", bytes, resolution)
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
/// and cropped as they were, in one record and a part each.
#[test]
fn a_document_kept_is_read_back_the_same() {
    let (_directory, store) = directory();
    let pages = a_turned_pair();
    let mut written = Vec::new();
    kept(drafting::keep(&store, &pages, &mut written));
    assert_eq!(pages_drafted(written.clone()), pages);
    let restored = kept(drafting::restored(&store));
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
    assert_eq!(pages_drafted(kept(drafting::restored(&store))), pages);
}

/// Verifies: R22.13. Technique: partition -- no store, no draft. Oracle:
/// specification -- nothing read back.
#[test]
fn no_draft_reads_back_as_no_pages() {
    let (_directory, store) = directory();
    assert_eq!(kept(drafting::restored(&store)).len(), 0);
    kept(drafting::keep(&store, &[], &mut Vec::new()));
    assert_eq!(kept(drafting::restored(&store)).len(), 0);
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
        drafting::restored(&store),
        Err(Error::Record(draft::Error::Header))
    ));
    write(&Version::new().with(label(draft::PAGE), Content::New(picture.scan().bytes())));
    assert!(matches!(drafting::restored(&store), Err(Error::NoRecord)));
    write(&Version::new().with(label(draft::RECORD), Content::New(one_page.as_bytes())));
    assert!(matches!(
        drafting::restored(&store),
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
    let refused = drafting::restored(&store);
    assert!(matches!(&refused, Err(Error::Page { .. })), "{refused:?}");
    fs::write(document(&store).join(INDEX), b"no index")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(matches!(drafting::restored(&store), Err(Error::Store(_))));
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
    assert_eq!(kept(drafting::restored(&store)).len(), 0);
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
            .block_on(drafts.restored())
            .unwrap_or_else(|| panic!("the worker answers"))
    };
    assert_eq!(kept(restore()).len(), 0);
    drafts.keep(a_turned_pair());
    let restored = kept(restore());
    assert_eq!(restored, a_turned_pair());
    // Kept again as read back: no page written again.
    drafts.keep(restored);
    drafts.end(Ending::Superseded(Newer::Emptied));
    assert_eq!(kept(restore()).len(), 0);
    drafts.keep(a_turned_pair());
    drafts.finish();
    assert_eq!(names(&document(&store)), ["1", "2", "3", INDEX]);
    // A worker finished answers nothing more, and finishes again at once.
    assert!(context.block_on(drafts.restored()).is_none());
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
    drafts.keep(a_turned_pair());
    drafts.end(Ending::Superseded(Newer::Emptied));
    let context = glib::MainContext::new();
    // The worker went on: it answers the next thing asked.
    let read = context
        .block_on(drafts.restored())
        .unwrap_or_else(|| panic!("the worker answers"));
    assert!(matches!(read, Err(Error::Store(_))), "{read:?}");
    drafts.finish();
}
