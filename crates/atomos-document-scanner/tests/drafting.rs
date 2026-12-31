// SPDX-License-Identifier: GPL-3.0-or-later

//! The draft on disk (`src/drafting.rs`, the rulebook's R22.13): a
//! document kept and read back the same, each page file written once and
//! removed once no page names it, the index replaced whole, a broken draft
//! refused whole, and a draft removed leaving what else is in its
//! directory. The worker is driven as the window drives it, its answers
//! awaited on a main context of the test's.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use atomos_document_scanner::drafting::{self, Drafted, Drafts, Error};
use atomos_document_scanner_model::draft;
use atomos_document_scanner_model::page::{CropChoice, Page, PaperSize, Scan};
use atomos_document_scanner_model::pixels::Rotation;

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

/// A directory of the test's own.
fn directory() -> tempfile::TempDir {
    tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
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
fn drafted_pages() -> Vec<Drafted> {
    let mut turned = page(40, 60, 150);
    turned.rotate_right();
    turned.set_crop(CropChoice::Paper(PaperSize::A5));
    vec![
        (page(20, 30, 300), draft::file_name(1, "image/png")),
        (turned, draft::file_name(2, "image/png")),
    ]
}

#[test]
fn a_document_kept_is_read_back_the_same() {
    let directory = directory();
    let draft = directory.path().join("draft");
    let pages = drafted_pages();
    kept(drafting::keep(&draft, &pages, &mut BTreeSet::new()));
    let restored = kept(drafting::restored(&draft));
    assert_eq!(restored.len(), 2);
    for ((page, file), (back, back_file)) in pages.iter().zip(&restored) {
        assert_eq!(file, back_file);
        assert_eq!(page.scan().bytes(), back.scan().bytes());
        assert_eq!(page.scan().resolution(), back.scan().resolution());
        assert_eq!(page.rotation(), back.rotation());
        assert_eq!(page.crop(), back.crop());
    }
    assert_eq!(restored[1].0.rotation(), Rotation::Right);
    assert_eq!(names(&draft), ["index", "page-1.png", "page-2.png"]);
}

#[test]
fn the_draft_is_the_persons_alone() {
    let directory = directory();
    let draft = directory.path().join("draft");
    kept(drafting::keep(
        &draft,
        &drafted_pages(),
        &mut BTreeSet::new(),
    ));
    let mode = |path: &Path| {
        fs::metadata(path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode(&draft), 0o700);
    assert_eq!(mode(&draft.join("index")), 0o600);
    assert_eq!(mode(&draft.join("page-1.png")), 0o600);
}

#[test]
fn a_page_file_written_before_is_not_written_again() {
    let directory = directory();
    let draft = directory.path().join("draft");
    let pages = drafted_pages();
    let mut written = BTreeSet::new();
    kept(drafting::keep(&draft, &pages, &mut written));
    // A file the worker wrote before is taken as it is.
    fs::write(draft.join("page-1.png"), b"kept before")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    kept(drafting::keep(&draft, &pages, &mut written));
    assert_eq!(
        fs::read(draft.join("page-1.png"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        b"kept before"
    );
    // One it did not write is written whole, whatever was there.
    kept(drafting::keep(&draft, &pages, &mut BTreeSet::new()));
    assert_eq!(
        fs::read(draft.join("page-1.png"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        pages[0].0.scan().bytes()
    );
}

#[test]
fn a_page_file_no_page_names_is_removed_and_nothing_else() {
    let directory = directory();
    let draft = directory.path().join("draft");
    let mut pages = drafted_pages();
    let mut written = BTreeSet::new();
    kept(drafting::keep(&draft, &pages, &mut written));
    fs::write(draft.join("notes.txt"), b"the person's")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    pages.remove(0);
    kept(drafting::keep(&draft, &pages, &mut written));
    assert_eq!(names(&draft), ["index", "notes.txt", "page-2.png"]);
    assert!(!written.contains("page-1.png"));
    assert_eq!(kept(drafting::restored(&draft)).len(), 1);
}

#[test]
fn no_draft_reads_back_as_no_pages() {
    let directory = directory();
    assert_eq!(
        kept(drafting::restored(&directory.path().join("draft"))).len(),
        0
    );
    assert_eq!(kept(drafting::restored(directory.path())).len(), 0);
}

#[test]
fn a_broken_index_is_refused_whole() {
    let directory = directory();
    let draft = directory.path().join("draft");
    kept(drafting::keep(
        &draft,
        &drafted_pages(),
        &mut BTreeSet::new(),
    ));
    fs::write(draft.join("index"), b"not a draft\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(matches!(
        drafting::restored(&draft),
        Err(Error::Index(draft::Error::Header))
    ));
    fs::write(draft.join("index"), vec![b'x'; draft::LONGEST + 1])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let refused = drafting::restored(&draft);
    assert!(
        matches!(&refused, Err(Error::TooLong { file }) if file == "index"),
        "{refused:?}"
    );
}

#[test]
fn a_page_file_missing_or_undecodable_is_refused_whole() {
    let directory = directory();
    let draft = directory.path().join("draft");
    kept(drafting::keep(
        &draft,
        &drafted_pages(),
        &mut BTreeSet::new(),
    ));
    fs::write(draft.join("page-2.png"), b"no picture")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let refused = drafting::restored(&draft);
    assert!(
        matches!(&refused, Err(Error::Page { file, .. }) if file == "page-2.png"),
        "{refused:?}"
    );
    fs::remove_file(draft.join("page-2.png"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let refused = drafting::restored(&draft);
    assert!(
        matches!(
            &refused,
            Err(Error::File { path, .. }) if path.ends_with("page-2.png")
        ),
        "{refused:?}"
    );
}

/// Verifies: REQ-SEC-250. Technique: partition -- a draft's file that
/// could not be read or written, and one longer than it may be. Oracle:
/// the journal's content rule (CONTRIBUTING §12d): the error says the
/// draft, and a file by the name the app gives it in the draft, never the
/// draft's path below the person's home, which stays theirs to read.
#[test]
fn a_draft_s_failure_never_names_its_path() {
    let path = Path::new("/home/ada/.local/share/atomos-document-scanner/draft/page-2.png");
    let unread = Error::File {
        path: path.to_path_buf(),
        source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
    };
    assert_eq!(unread.to_string(), "the draft could not be read or written");
    assert!(
        matches!(&unread, Error::File { path: held, .. } if held == path),
        "{unread:?}"
    );
    assert_eq!(
        Error::TooLong {
            file: String::from("index")
        }
        .to_string(),
        "the draft's file index is longer than it may be"
    );
}

#[test]
fn a_draft_that_cannot_be_written_is_said() {
    let directory = directory();
    let blocked = directory.path().join("blocked");
    fs::write(&blocked, b"a file where the directory would be")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let refused = drafting::keep(
        &blocked.join("draft"),
        &drafted_pages(),
        &mut BTreeSet::new(),
    );
    assert!(matches!(refused, Err(Error::File { .. })), "{refused:?}");
}

#[test]
fn a_draft_removed_leaves_what_else_is_in_its_directory() {
    let directory = directory();
    let draft = directory.path().join("draft");
    kept(drafting::keep(
        &draft,
        &drafted_pages(),
        &mut BTreeSet::new(),
    ));
    kept(drafting::removed(&draft));
    assert!(!draft.exists());
    kept(drafting::removed(&draft));
    kept(drafting::keep(
        &draft,
        &drafted_pages(),
        &mut BTreeSet::new(),
    ));
    fs::write(draft.join("notes.txt"), b"the person's")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    kept(drafting::removed(&draft));
    assert_eq!(names(&draft), ["notes.txt"]);
}

#[test]
fn the_worker_does_what_is_asked_in_order() {
    let directory = directory();
    let draft = directory.path().join("draft");
    let drafts = Drafts::in_directory(draft.clone());
    let context = glib::MainContext::new();
    let restore = || {
        context
            .block_on(drafts.restored())
            .unwrap_or_else(|| panic!("the worker answers"))
    };
    assert_eq!(kept(restore()).len(), 0);
    drafts.keep(drafted_pages());
    assert_eq!(kept(restore()).len(), 2);
    drafts.remove();
    assert_eq!(kept(restore()).len(), 0);
    drafts.keep(drafted_pages());
    drafts.finish();
    assert_eq!(names(&draft), ["index", "page-1.png", "page-2.png"]);
    // A worker finished answers nothing more, and finishes again at once.
    assert!(context.block_on(drafts.restored()).is_none());
    drafts.finish();
}

#[test]
fn a_worker_that_cannot_keep_the_draft_says_so_and_goes_on() {
    let directory = directory();
    let blocked = directory.path().join("blocked");
    fs::write(&blocked, b"a file where the directory would be")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let drafts = Drafts::in_directory(blocked.join("draft"));
    drafts.keep(drafted_pages());
    let context = glib::MainContext::new();
    // The worker went on: it answers the next thing asked.
    let read = context
        .block_on(drafts.restored())
        .unwrap_or_else(|| panic!("the worker answers"));
    assert!(matches!(read, Err(Error::File { .. })), "{read:?}");
    drafts.finish();
}
