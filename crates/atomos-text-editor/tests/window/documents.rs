// SPDX-License-Identifier: GPL-3.0-or-later

//! Documents in the window: typed, opened where the command line asks,
//! saved with their encoding and line ends, changed on disk, gone through by
//! line, closed and reopened, and the settings their modelines and
//! `.editorconfig` files give; and files of a file system of the test's own,
//! read-only, on a volume mounted when asked or one that cannot be mounted.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use atomos_desktop_testkit::harness::Test;
use atomos_text_editor::document::Document;
use atomos_text_editor::page::Page;
use atomos_text_editor::position_label::PositionLabel;
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use sourceview5::prelude::*;

use super::{
    activate, at, descendants, drained, fresh_settings, opened, page, said, scratch, session,
    text_of, until, window, windows,
};

/// The tests of this part.
pub(super) fn document_tests() -> Vec<Test> {
    vec![
        Test::new("typing_names_the_document_and_marks_it", typed),
        Test::new("a_file_opens_with_its_cursor_where_asked", cursor_asked),
        Test::new("a_file_opened_twice_is_raised", opened_twice),
        Test::new("line_ends_and_encoding_survive_a_save", round_trip),
        Test::new("a_draft_is_saved_where_the_person_names", saved_as),
        Test::new("a_change_on_disk_is_shown_and_read_again", changed_on_disk),
        Test::new("go_to_line_moves_the_cursor", go_to_line),
        Test::new("a_closed_file_is_reopened", reopened),
        Test::new("a_modeline_sets_the_page", modeline),
        Test::new("an_editorconfig_file_sets_the_page", editorconfig),
        Test::new("standard_input_becomes_a_document", standard_input),
        Test::new("a_file_that_cannot_be_read_is_said", unreadable),
        Test::new(
            "a_file_of_a_read_only_file_system_is_read_and_marked",
            read_only_file_system,
        ),
        Test::new(
            "a_file_on_a_volume_that_cannot_be_mounted_is_said",
            unmountable,
        ),
        Test::new(
            "a_file_on_a_volume_not_mounted_is_read_after_one_mount",
            mounted_once,
        ),
    ]
}

/// Typing names a new document by its first words and marks it modified.
fn typed() {
    let window = window();
    let page = page(&window);
    page.document().insert_at_cursor("Shopping list\nmilk\n");
    drained();
    assert_eq!(
        page.title(),
        "Shopping list milk",
        "one line break is a space, as upstream's"
    );
    assert!(page.is_modified());
    assert_eq!(
        window.title().as_deref(),
        Some("Shopping list milk (Draft) - Text Editor")
    );
    page.document().set_modified(false);
    window.destroy();
}

/// The command line's `+3:2` places the cursor; a file is titled by its
/// name, and its directory written home-relative.
fn cursor_asked() {
    let scratch = scratch();
    let window = window();
    let path = scratch.path().join("lines.txt");
    std::fs::write(&path, "one\ntwo\nthree\nfour\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let file = gio::File::for_path(&path);
    session().open_at(&file, at(3, Some(2)));
    let (page, _) = opened(
        &window,
        scratch.path(),
        "lines.txt",
        b"one\ntwo\nthree\nfour\n",
    );
    let cursor = page.document().cursor();
    assert_eq!((cursor.line, cursor.column), (3, Some(2)));
    assert_eq!(page.title(), "lines.txt");
    assert!(!page.is_modified());
    assert_eq!(
        window.pages().len(),
        1,
        "the empty new document was replaced"
    );
    window.destroy();
}

/// A file already open is raised, not opened again.
fn opened_twice() {
    let scratch = scratch();
    let window = window();
    let (_, file) = opened(&window, scratch.path(), "once.txt", b"once\n");
    windows().new_draft(&window);
    windows().open(&window, &file, None);
    drained();
    assert_eq!(window.pages().len(), 2);
    assert!(
        page(&window)
            .document()
            .file()
            .is_some_and(|shown| shown.equal(&file))
    );
    window.destroy();
}

/// A Latin-1 file with Windows line ends is saved as it was read: read in
/// the legacy set of the person's language, Windows-1252 under `C.UTF-8`,
/// which holds every Latin-1 letter at the same byte.
fn round_trip() {
    let scratch = scratch();
    let window = window();
    let (page, _) = opened(&window, scratch.path(), "latin.txt", b"caf\xe9\r\nb\r\n");
    let document = page.document();
    assert_eq!(
        document.charset(),
        "WINDOWS-1252",
        "the legacy set of the person's language"
    );
    assert_eq!(document.newline_type(), sourceview5::NewlineType::CrLf);
    let start = document.start_iter();
    document.place_cursor(&start);
    document.insert_at_cursor("x");
    activate(&page, "page.save");
    until("the save", || !document.is_modified() && !document.busy());
    let written = std::fs::read(scratch.path().join("latin.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(written, b"xcaf\xe9\r\nb\r\n");
    window.destroy();
}

/// A draft saved to a file takes the file, and its draft is gone.
fn saved_as() {
    let scratch = scratch();
    let window = window();
    let page = page(&window);
    let document = page.document();
    document.insert_at_cursor("saved\n");
    let target = gio::File::for_path(scratch.path().join("saved.txt"));
    let done = std::rc::Rc::new(std::cell::Cell::new(false));
    let flag = done.clone();
    let saving = document.clone();
    glib::spawn_future_local(async move {
        saving
            .save(Some(&target))
            .await
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        flag.set(true);
    });
    until("the save", || done.get());
    assert_eq!(
        std::fs::read_to_string(scratch.path().join("saved.txt"))
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        "saved\n\n"
    );
    assert_eq!(page.title(), "saved.txt");
    assert!(!document.is_draft());
    assert!(!page.is_modified());
    window.destroy();
}

/// A file changed by another program shows the info bar; reading it again
/// takes the new text.
fn changed_on_disk() {
    let scratch = scratch();
    let window = window();
    let (page, _) = opened(&window, scratch.path(), "watched.txt", b"before\n");
    let document = page.document();
    // Another program's write, its time set apart from the time read --
    // the clock may not have moved on since -- before the file is closed.
    let mut changed = std::fs::File::create(scratch.path().join("watched.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::io::Write::write_all(&mut changed, b"after\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    changed
        .set_modified(std::time::SystemTime::UNIX_EPOCH)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drop(changed);
    until("the change being noticed", || {
        document.externally_modified()
    });
    // Nothing of the person's to lose: read again at once, unasked.
    activate(&page, "page.discard-changes");
    assert!(
        adw::prelude::AdwApplicationWindowExt::visible_dialog(&window).is_none(),
        "asked with nothing to lose"
    );
    until("the file read again", || text_of(&document) == "after");
    assert!(!document.externally_modified());
    window.destroy();
}

/// The go-to-line bar takes a line and a column, and refuses what is none;
/// the jump's position is shown over the text where the preferences show
/// line numbers, and nowhere else: line numbers of the page's own, as a
/// modeline gives them, do not show it (upstream reads the application's
/// setting, `editor-page.c:302`).
fn go_to_line() {
    let window = window();
    let page = page(&window);
    let document = page.document();
    let label = descendants(page.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<PositionLabel>().ok())
        .unwrap_or_else(|| panic!("the page has no position label"));
    document.set_text("a\nbb\nccc\ndddd\n");
    activate(&page, "page.show-goto-line");
    assert!(page.go_to("3:2"));
    assert_eq!(document.cursor().line, 3);
    assert_eq!(document.cursor().column, Some(2));
    assert!(
        !label.is_visible(),
        "the position is shown without line numbers"
    );
    assert!(!page.go_to("x"));
    page.page_settings().set_property("show-line-numbers", true);
    assert!(page.go_to("2"));
    assert!(
        !label.is_visible(),
        "the position is shown with the page's own line numbers"
    );
    fresh_settings()
        .set_boolean(atomos_text_editor::settings::keys::SHOW_LINE_NUMBERS, true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(page.go_to("99"));
    assert_eq!(document.cursor().line, 5);
    assert!(
        label.is_visible(),
        "the position is not shown beside line numbers"
    );
    document.set_modified(false);
    window.destroy();
    fresh_settings();
}

/// A closed file comes back with the reopen action.
fn reopened() {
    let scratch = scratch();
    let window = window();
    let (_, file) = opened(&window, scratch.path(), "closed.txt", b"closed\n");
    activate(&window, "win.close-current-page");
    until("the page closing", || window.pages().is_empty());
    activate(&window, "win.undo-close-page");
    until("the page reopening", || {
        window.visible_page().is_some_and(|page| {
            page.document()
                .file()
                .is_some_and(|shown| shown.equal(&file))
        })
    });
    window.destroy();
}

/// A modeline sets the tab width and spaces for its page.
fn modeline() {
    let scratch = scratch();
    let window = window();
    let (page, _) = opened(
        &window,
        scratch.path(),
        "moded.txt",
        b"text\n# vim: set ts=4 sw=4 et:\n",
    );
    let settings = page.page_settings();
    until("the modeline read", || {
        settings.property::<u32>("tab-width") == 4
    });
    assert!(settings.property::<bool>("insert-spaces-instead-of-tabs"));
    assert_eq!(page.view().tab_width(), 4);
    window.destroy();
}

/// An `.editorconfig` file above a document sets its indentation.
fn editorconfig() {
    let scratch = scratch();
    std::fs::write(
        scratch.path().join(".editorconfig"),
        "root = true\n[*.txt]\nindent_style = space\nindent_size = 3\n",
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    let (page, _) = opened(&window, scratch.path(), "configured.txt", b"text\n");
    let settings = page.page_settings();
    until("the .editorconfig read", || {
        settings.property::<i32>("indent-width") == 3
    });
    assert!(settings.property::<bool>("insert-spaces-instead-of-tabs"));
    window.destroy();
}

/// Text piped in becomes a new, unsaved document.
fn standard_input() {
    let window = window();
    let document = page(&window).document();
    let stream = gio::MemoryInputStream::from_bytes(&glib::Bytes::from_static(b"piped\n"));
    let done = std::rc::Rc::new(std::cell::Cell::new(false));
    let flag = done.clone();
    let reading = document.clone();
    glib::spawn_future_local(async move {
        reading
            .load_stream(stream.upcast_ref())
            .await
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        flag.set(true);
    });
    until("standard input read", || done.get());
    assert_eq!(text_of(&document), "piped");
    assert!(document.is_modified());
    document.set_modified(false);
    window.destroy();
}

/// A file that cannot be read shows the failure in the info bar.
fn unreadable() {
    let scratch = scratch();
    let window = window();
    let directory = scratch.path().join("a-directory");
    std::fs::create_dir(&directory).unwrap_or_else(|error| panic!("{}", said(&error)));
    let file = gio::File::for_path(Path::new(&directory));
    windows().open(&window, &file, None);
    until("the failure", || {
        window
            .visible_page()
            .is_some_and(|page| page.document().failure().is_some() && !page.document().busy())
    });
    window.destroy();
}

/// A file system of the test's own, as each of `GVfs`'s backends is one:
/// every file a local file underneath, on a file system that is read-only,
/// on a volume of the kind [`stand_in::Volume`] says.
mod stand_in {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};

    use gio::prelude::*;
    use gio::subclass::prelude::*;

    /// The volume a file of the stand-in lies on.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Volume {
        /// Mounted.
        Mounted,
        /// Not mounted until a mount is asked, which succeeds.
        Mountable,
        /// Mounted when asked, and still said not mounted after.
        Stubborn,
        /// Not mounted, and a mount is refused as not supported.
        Unmountable,
    }

    /// What a file of the stand-in and its copies share.
    #[derive(Debug)]
    pub(super) struct Shared {
        /// The local file underneath.
        pub(super) local: gio::File,
        /// The volume it lies on.
        pub(super) volume: Volume,
        /// How often its state was asked.
        pub(super) queries: AtomicUsize,
        /// How often a mount of its volume was asked.
        pub(super) mounts: AtomicUsize,
    }

    /// The file's subclass.
    #[derive(Debug, Default)]
    pub(super) struct StandIn {
        /// What it shares with its copies, set as it is made.
        pub(super) shared: OnceLock<Arc<Shared>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for StandIn {
        const NAME: &'static str = "AtomosTextEditorTestStandInFile";
        type Type = super::StandInFile;
        type Interfaces = (gio::File,);
    }

    impl ObjectImpl for StandIn {}

    impl StandIn {
        /// What it shares with its copies.
        fn shared(&self) -> &Shared {
            self.shared
                .get()
                .unwrap_or_else(|| panic!("a stand-in file was made without its file"))
        }

        /// The local file underneath.
        fn local(&self) -> &gio::File {
            &self.shared().local
        }
    }

    impl FileImpl for StandIn {
        fn dup(&self) -> gio::File {
            let shared = self.shared.get().cloned();
            super::StandInFile::sharing(shared).upcast()
        }

        fn hash(&self) -> u32 {
            self.local().uri().bytes().fold(0_u32, |hash, byte| {
                hash.wrapping_mul(31).wrapping_add(u32::from(byte))
            })
        }

        fn equal(&self, other: &gio::File) -> bool {
            other
                .downcast_ref::<super::StandInFile>()
                .is_some_and(|other| other.imp().local().equal(self.local()))
        }

        fn is_native(&self) -> bool {
            true
        }

        fn has_uri_scheme(&self, uri_scheme: &str) -> bool {
            self.local().has_uri_scheme(uri_scheme)
        }

        fn uri_scheme(&self) -> Option<String> {
            self.local().uri_scheme().map(|scheme| scheme.to_string())
        }

        fn basename(&self) -> Option<PathBuf> {
            self.local().basename()
        }

        fn path(&self) -> Option<PathBuf> {
            self.local().path()
        }

        fn uri(&self) -> String {
            self.local().uri().to_string()
        }

        fn parse_name(&self) -> String {
            self.local().parse_name().to_string()
        }

        fn parent(&self) -> Option<gio::File> {
            self.local().parent()
        }

        fn has_prefix(&self, prefix: &gio::File) -> bool {
            self.local().has_prefix(prefix)
        }

        fn relative_path(&self, descendant: &gio::File) -> Option<PathBuf> {
            self.local().relative_path(descendant)
        }

        fn resolve_relative_path(&self, relative_path: impl AsRef<std::path::Path>) -> gio::File {
            self.local().resolve_relative_path(relative_path)
        }

        fn child_for_display_name(&self, display_name: &str) -> Result<gio::File, glib::Error> {
            self.local().child_for_display_name(display_name)
        }

        fn enumerate_children(
            &self,
            attributes: &str,
            flags: gio::FileQueryInfoFlags,
            cancellable: Option<&gio::Cancellable>,
        ) -> Result<gio::FileEnumerator, glib::Error> {
            self.local()
                .enumerate_children(attributes, flags, cancellable)
        }

        fn query_info(
            &self,
            attributes: &str,
            flags: gio::FileQueryInfoFlags,
            cancellable: Option<&gio::Cancellable>,
        ) -> Result<gio::FileInfo, glib::Error> {
            let shared = self.shared();
            shared.queries.fetch_add(1, Ordering::SeqCst);
            let mounted = match shared.volume {
                Volume::Mounted => true,
                Volume::Mountable => shared.mounts.load(Ordering::SeqCst) > 0,
                Volume::Stubborn | Volume::Unmountable => false,
            };
            if !mounted {
                return Err(glib::Error::new(
                    gio::IOErrorEnum::NotMounted,
                    "the stand-in's volume is not mounted",
                ));
            }
            let info = shared.local.query_info(attributes, flags, cancellable)?;
            info.set_attribute_boolean(gio::FILE_ATTRIBUTE_FILESYSTEM_READONLY, true);
            Ok(info)
        }

        fn query_filesystem_info(
            &self,
            attributes: &str,
            cancellable: Option<&gio::Cancellable>,
        ) -> Result<gio::FileInfo, glib::Error> {
            let info = self
                .local()
                .query_filesystem_info(attributes, cancellable)?;
            info.set_attribute_boolean(gio::FILE_ATTRIBUTE_FILESYSTEM_READONLY, true);
            Ok(info)
        }

        fn find_enclosing_mount(
            &self,
            cancellable: Option<&gio::Cancellable>,
        ) -> Result<gio::Mount, glib::Error> {
            self.local().find_enclosing_mount(cancellable)
        }

        /// Counts the request and completes it: whether the volume
        /// mounts is [`Self::mount_enclosing_volume_finish`]'s to say.
        /// gio-rs makes a result of one's own (a `GTask`) only in unsafe
        /// code, which the crate forbids. The completion handed back is
        /// gio-rs's fallback for a mountable's mount (`GFileIface` has no
        /// `mount_mountable` here: gio 0.22 `subclass/file.rs:1327-1335`),
        /// a result tagged `g_file_mount_mountable`; GIO's public rule
        /// (`g_file_mount_enclosing_volume_finish`) passes a result not
        /// tagged as a volume's mount to the file's own finish, which reads
        /// nothing of it.
        fn mount_enclosing_volume<P: FnOnce(&Self::Type, &gio::AsyncResult) + 'static>(
            &self,
            flags: gio::MountMountFlags,
            mount_operation: Option<&gio::MountOperation>,
            cancellable: Option<&gio::Cancellable>,
            callback: Option<P>,
        ) {
            self.shared().mounts.fetch_add(1, Ordering::SeqCst);
            self.parent_mount_mountable(flags, mount_operation, cancellable, callback);
        }

        /// The volume is mounted, unless it cannot be.
        fn mount_enclosing_volume_finish(&self, _: &gio::AsyncResult) -> Result<(), glib::Error> {
            if self.shared().volume == Volume::Unmountable {
                return Err(glib::Error::new(
                    gio::IOErrorEnum::NotSupported,
                    "the stand-in's volume cannot be mounted",
                ));
            }
            Ok(())
        }

        fn read_fn(
            &self,
            cancellable: Option<&gio::Cancellable>,
        ) -> Result<gio::FileInputStream, glib::Error> {
            self.local().read(cancellable)
        }

        fn monitor_dir(
            &self,
            flags: gio::FileMonitorFlags,
            cancellable: Option<&gio::Cancellable>,
        ) -> Result<gio::FileMonitor, glib::Error> {
            self.local().monitor_directory(flags, cancellable)
        }

        fn monitor_file(
            &self,
            flags: gio::FileMonitorFlags,
            cancellable: Option<&gio::Cancellable>,
        ) -> Result<gio::FileMonitor, glib::Error> {
            self.local().monitor_file(flags, cancellable)
        }
    }
}

glib::wrapper! {
    /// A file of the stand-in file system.
    struct StandInFile(ObjectSubclass<stand_in::StandIn>) @implements gio::File;
}

impl StandInFile {
    /// The stand-in for the local file `path`, on `volume`.
    fn new(path: &Path, volume: stand_in::Volume) -> Self {
        Self::sharing(Some(Arc::new(stand_in::Shared {
            local: gio::File::for_path(path),
            volume,
            queries: std::sync::atomic::AtomicUsize::new(0),
            mounts: std::sync::atomic::AtomicUsize::new(0),
        })))
    }

    /// A file sharing `shared`.
    fn sharing(shared: Option<Arc<stand_in::Shared>>) -> Self {
        let file: Self = glib::Object::new();
        if let Some(shared) = shared {
            let _ = file.imp().shared.set(shared);
        }
        file
    }

    /// How often its state was asked.
    fn queries(&self) -> usize {
        self.imp()
            .shared
            .get()
            .map_or(0, |shared| shared.queries.load(Ordering::SeqCst))
    }

    /// How often a mount of its volume was asked.
    fn mounts(&self) -> usize {
        self.imp()
            .shared
            .get()
            .map_or(0, |shared| shared.mounts.load(Ordering::SeqCst))
    }
}

/// `document` read, the load's error where it failed.
fn load_outcome(document: &Document) -> Result<(), glib::Error> {
    let outcome = std::rc::Rc::new(std::cell::RefCell::new(None));
    let given = outcome.clone();
    let reading = document.clone();
    glib::spawn_future_local(async move {
        let read = reading
            .load(super::pages::consented(&reading), None)
            .await
            .map(|_| ());
        given.replace(Some(read));
    });
    until("the document read", || outcome.borrow().is_some());
    outcome
        .take()
        .unwrap_or_else(|| panic!("the read gave nothing"))
}

/// A file of a read-only file system is read and marked read-only, the
/// window showing the mark.
fn read_only_file_system() {
    let scratch = scratch();
    let path = scratch.path().join("kept.txt");
    std::fs::write(&path, "kept\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let file = StandInFile::new(&path, stand_in::Volume::Mounted);
    let document = Document::for_file(scratch.path(), file.upcast_ref());
    assert!(!document.read_only());
    load_outcome(&document).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(text_of(&document), "kept");
    assert!(
        document.read_only(),
        "the read-only file system was not marked"
    );
    assert!(file.queries() > 0, "the file's state was not asked");
    let window = window();
    let page = Page::new(&document, &session().settings());
    window.add_page(&page, false);
    window.raise(&page);
    drained();
    let marks: Vec<gtk::Image> = descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Image>().ok())
        .filter(|image| {
            image.icon_name().as_deref() == Some("changes-prevent-symbolic") && image.is_visible()
        })
        .collect();
    assert_eq!(marks.len(), 1, "the window shows no read-only mark");
    window.destroy();
}

/// A file on a volume that is not mounted is mounted first; where its
/// volume cannot be mounted, the load fails with that, said as the
/// document's failure.
fn unmountable() {
    let scratch = scratch();
    let path = scratch.path().join("away.txt");
    std::fs::write(&path, "away\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let file = StandInFile::new(&path, stand_in::Volume::Unmountable);
    let document = Document::for_file(scratch.path(), file.upcast_ref());
    match load_outcome(&document) {
        Err(error) => assert!(
            error.matches(gio::IOErrorEnum::NotSupported),
            "{}",
            said(&error)
        ),
        Ok(()) => panic!("a file on a volume that cannot be mounted was read"),
    }
    assert!(
        document
            .failure()
            .is_some_and(|error| error.matches(gio::IOErrorEnum::NotSupported))
    );
    assert_eq!(file.queries(), 1, "asked again without a mount");
    assert_eq!(file.mounts(), 1, "the mount was not asked once");
    assert_eq!(text_of(&document), "");
}

/// A file on a volume that is not mounted is read whole once its volume
/// is mounted, which is asked once: its state is asked again then, and
/// kept (the read-only file system marked). Where the volume is still said
/// not mounted after its mount, no second mount is asked: the read fails
/// with that, said as the document's failure.
fn mounted_once() {
    let scratch = scratch();
    let path = scratch.path().join("mounted.txt");
    std::fs::write(&path, "mounted\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let file = StandInFile::new(&path, stand_in::Volume::Mountable);
    let document = Document::for_file(scratch.path(), file.upcast_ref());
    load_outcome(&document).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(text_of(&document), "mounted");
    assert_eq!(file.mounts(), 1, "the mount was not asked once");
    assert!(
        file.queries() >= 2,
        "the state was not asked again after the mount"
    );
    assert!(
        document.read_only(),
        "the state asked after the mount was not kept"
    );
    assert!(document.failure().is_none());

    let file = StandInFile::new(&path, stand_in::Volume::Stubborn);
    let document = Document::for_file(scratch.path(), file.upcast_ref());
    match load_outcome(&document) {
        Err(error) => assert!(
            error.matches(gio::IOErrorEnum::NotMounted),
            "{}",
            said(&error)
        ),
        Ok(()) => panic!("a file on a volume still not mounted was read"),
    }
    assert_eq!(
        file.mounts(),
        1,
        "a volume still not mounted was mounted again"
    );
    assert!(
        document
            .failure()
            .is_some_and(|error| error.matches(gio::IOErrorEnum::NotMounted))
    );
    assert_eq!(text_of(&document), "");
}
