// SPDX-License-Identifier: GPL-3.0-or-later

//! A save onto a full disk, as a person meets it (clarity round 68, V68-2):
//! GIO writes a file in place where it is reached through a symbolic link,
//! has a second hard link, or lies in a folder the person may not write in,
//! so that a write that fails part way leaves it cut. That cut is the
//! editor's own change: once there is room the next save writes the whole
//! text, and no info bar blames another program or offers Discard Changes
//! and Reload, which would read the cut file over the person's text. A
//! change another program makes after the failed write is still refused.
//!
//! The disk is a tmpfs of a few pages, mounted in a mount namespace of the
//! test's own, in a user namespace of its own, so that the kernel fails the
//! write as a full disk does, the editor's code unchanged; its user is the
//! test's, mapped to itself. Once the room is mounted no program the
//! process starts can hold a capability -- the bounding set emptied, none
//! inheritable and none ambient, as the kernel makes a new user
//! namespace's first process, and a user other than 0 gains none at its
//! start -- so that the tests, and every case first proves it, may not
//! write in a folder made read-only; the process itself keeps what its
//! namespace gave it, to take the room away after the tests. A process
//! with a second thread is refused
//! a user namespace, and the window harness starts its display's bus as a
//! thread: so `main` enters the namespaces first, on the one thread there
//! is, and the harness's process for the tests, started by it, inherits
//! them and is told the room by [`ROOM`] -- or why there is none, by
//! [`NO_ROOM`], which each test then fails with.

#[path = "common/second_writer.rs"]
mod second_writer;

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use adw::prelude::*;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::picture;
use atomos_desktop_testkit::wait::{completed, drained, until};
use atomos_syscall::mount::{MountFlags, UnmountFlags};
use atomos_syscall::thread::CapabilitySet;
use atomos_syscall_process::Errno;
use atomos_syscall_process::thread::UnshareFlags;
use atomos_testkit::read_only::ReadOnly;
use atomos_text_editor::consent::Consent;
use atomos_text_editor::document::{self, Document};
use atomos_text_editor::page::Page;
use atomos_text_editor::settings;

use crate::second_writer::{SECOND_WRITER, second_write};

/// The variable that tells the harness's process for the tests where the
/// room is mounted.
const ROOM: &str = "ATOMOS_TEXT_EDITOR_ROOM";

/// The variable that tells the harness's process for the tests why no
/// room could be mounted.
const NO_ROOM: &str = "ATOMOS_TEXT_EDITOR_NO_ROOM";

/// The room's mount options: 64 pages, readable by its owner alone.
const ROOM_OPTIONS: &str = "size=256k,mode=0700";

/// The file's text before the person's edit: 4,096 lines, 64 KiB.
fn old_text() -> Vec<u8> {
    (0..4096)
        .flat_map(|line| format!("Zeile {line:05} alt\n").into_bytes())
        .collect()
}

/// What the person types at the text's start: 32 KiB, so that the text
/// saved is larger than the room the cut file and the filler leave.
fn typed_at_start() -> String {
    "NEU ".repeat(8192)
}

/// One of the saves of a [`FullRoom`]'s document, its result.
type SaveOf = fn(&FullRoom) -> Result<(), glib::Error>;

fn main() -> ExitCode {
    let harness = Harness::new(vec![
        Test::new(
            "a_save_cut_through_a_symbolic_link_writes_the_whole_text_once_there_is_room",
            || written_whole_with_room(Reached::SymbolicLink),
        ),
        Test::new(
            "a_save_cut_in_a_file_of_two_hard_links_writes_the_whole_text_once_there_is_room",
            || written_whole_with_room(Reached::HardLink),
        ),
        Test::new(
            "a_save_cut_in_a_folder_the_person_may_not_write_in_writes_the_whole_text_once_there_is_room",
            || written_whole_with_room(Reached::UnwritableFolder),
        ),
        Test::new(
            "a_save_failed_beside_its_file_leaves_it_whole_and_writes_the_whole_text_once_there_is_room",
            || written_whole_with_room(Reached::Plainly),
        ),
        Test::new(
            "another_program_s_change_after_a_save_cut_through_a_symbolic_link_is_not_saved_over",
            || refused_after_foreign_change(Reached::SymbolicLink),
        ),
        Test::new(
            "another_program_s_change_after_a_save_cut_in_a_file_of_two_hard_links_is_not_saved_over",
            || refused_after_foreign_change(Reached::HardLink),
        ),
        Test::new(
            "another_program_s_change_after_a_save_cut_in_an_unwritable_folder_is_not_saved_over",
            || refused_after_foreign_change(Reached::UnwritableFolder),
        ),
        Test::new(
            "a_save_failed_over_a_file_another_program_deleted_writes_the_whole_text_once_there_is_room",
            || written_whole_with_room(Reached::Deleted),
        ),
        Test::new(
            "a_save_as_another_name_failed_on_a_full_disk_leaves_the_own_file_s_save_unrefused",
            save_as_failed_elsewhere,
        ),
    ])
    .schemas(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/settings"));
    // The harness's process for the tests: the room is its parent's.
    if std::env::var_os(ROOM).is_some() || std::env::var_os(NO_ROOM).is_some() {
        return concluded(harness);
    }
    let directory = tempfile::Builder::new()
        .prefix("atomos-text-editor-room-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mounted = room_mounted(directory.path());
    let harness = match &mounted {
        Ok(()) => harness.environment(ROOM, directory.path()),
        Err(why) => harness.environment(NO_ROOM, why),
    };
    let code = concluded(harness);
    // The room gone before its directory is: a mount point is not removed.
    // Where no room was made, there is none to take away, and the tests
    // said why.
    if mounted.is_ok()
        && let Err(why) = atomos_syscall::mount::unmount(directory.path(), UnmountFlags::DETACH)
    {
        panic!(
            "the room at {} stays mounted: {why}",
            directory.path().display()
        );
    }
    code
}

/// The harness's run, its error said whole.
fn concluded(harness: Harness) -> ExitCode {
    harness
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The calling process, which has no other thread yet, given a user and a
/// mount namespace of its own, a tmpfs of [`ROOM_OPTIONS`] mounted at
/// `room`, and then no capability a program it starts could hold: what
/// failed where it did not.
fn room_mounted(room: &Path) -> Result<(), String> {
    let (user, group) = (
        atomos_syscall::process::geteuid().as_raw(),
        atomos_syscall::process::getegid().as_raw(),
    );
    atomos_syscall_process::thread::unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNS)
        .map_err(|why| format!("a user and a mount namespace: {why}"))?;
    for (file, written) in [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("{user} {user} 1")),
        ("/proc/self/gid_map", format!("{group} {group} 1")),
    ] {
        std::fs::write(file, written)
            .map_err(|why| format!("{file}: {}", atomos_error::said(&why)))?;
    }
    atomos_syscall::mount::mount(
        "atomos-text-editor-room",
        room,
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        ROOM_OPTIONS,
    )
    .map_err(|why| format!("the room mounted: {why}"))?;
    // No program it starts holds a capability: its bounding set emptied,
    // and none inheritable and none ambient, as the kernel makes a new user
    // namespace's first process; a program started under another user than
    // 0 gains none of the rest (capabilities(7)). It keeps what its
    // namespace gave it, to take the room away once the tests have run.
    (0..u64::BITS)
        .try_for_each(|bit| {
            match atomos_syscall::thread::remove_capability_from_bounding_set(
                CapabilitySet::from_bits_retain(1 << bit),
            ) {
                Err(Errno::INVAL) => Ok(()),
                dropped => dropped,
            }
        })
        .map_err(|why| format!("its bounding set emptied: {why}"))
}

/// The room the parent mounted; the test fails with why there is none.
fn room() -> PathBuf {
    std::env::var_os(ROOM).map_or_else(
        || {
            panic!(
                "no room of the test's own: {}",
                std::env::var(NO_ROOM).unwrap_or_default()
            )
        },
        PathBuf::from,
    )
}

/// How the file the person opened is reached, which decides how GIO
/// writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reached {
    /// Through a symbolic link to it: written in place.
    SymbolicLink,
    /// By one of its two hard links: written in place.
    HardLink,
    /// In a folder the person may not write in: written in place.
    UnwritableFolder,
    /// By its one name in a folder the person may write in: written beside
    /// it and moved over it, so that a failed write leaves it as it was.
    Plainly,
    /// By its one name, deleted by another program after it was read: made
    /// anew by the save, which a failed write leaves cut.
    Deleted,
}

impl Reached {
    /// The name of the folder of the room its case is made in.
    fn folder(self) -> &'static str {
        match self {
            Self::SymbolicLink => "symbolic-link",
            Self::HardLink => "hard-link",
            Self::UnwritableFolder => "unwritable-folder",
            Self::Plainly => "plainly",
            Self::Deleted => "deleted",
        }
    }
}

/// A file of the room opened in a page, the person's text typed in it,
/// and the room filled: what each test starts from, taken away whole --
/// the window, the filler and the folder -- however the test ends.
struct FullRoom {
    /// The window the page is shown in.
    window: adw::Window,
    /// The page of the document.
    page: Page,
    /// The document.
    document: Document,
    /// The file's own path, which every name of it reaches.
    target: PathBuf,
    /// The path the person opened.
    opened: PathBuf,
    /// The case's folder and the room's filler.
    place: RoomPlace,
    /// The directory of the document's drafts, outside the room.
    _drafts: tempfile::TempDir,
}

impl FullRoom {
    /// The file `text.txt` of [`old_text`] in a folder of its own of the
    /// room, opened as `reached` says, [`typed_at_start`] put at its start,
    /// and the room then filled.
    fn made(reached: Reached) -> Self {
        let room = room();
        unwritable_folder_refuses(&room);
        let mut place = RoomPlace {
            read_only: None,
            folder: tempfile::Builder::new()
                .prefix(reached.folder())
                .tempdir_in(&room)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            filler: room.join("filler"),
        };
        let folder = place.folder.path().to_owned();
        let target = folder.join("text.txt");
        std::fs::write(&target, old_text())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let opened = match reached {
            Reached::SymbolicLink => {
                let link = folder.join("link.txt");
                std::os::unix::fs::symlink(&target, &link)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                link
            }
            Reached::HardLink => {
                atomos_testkit::links::hard(&target, folder.join("second-name.txt"))
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                target.clone()
            }
            Reached::UnwritableFolder | Reached::Plainly | Reached::Deleted => target.clone(),
        };
        if reached == Reached::UnwritableFolder {
            place.read_only = Some(
                ReadOnly::of([folder.clone()])
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            );
        }
        // The person's alone whatever the umask, as the store keeps drafts
        // only where nobody else may write.
        let drafts = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let document = Document::for_file(drafts.path(), &gio::File::for_path(&opened));
        let loading = document.clone();
        let consent = Consent::unchanged(&document)
            .unwrap_or_else(|| panic!("a document made for its file holds changes"));
        completed(
            "the file read",
            async move { loading.load(consent, None).await },
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let page = Page::new(&document, &gio::Settings::new(settings::SCHEMA.word()));
        let window = adw::Window::new();
        window.set_default_size(640, 480);
        window.set_content(Some(&page));
        picture::presented(&window)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        document.place_cursor(&document.start_iter());
        document.insert_at_cursor(&typed_at_start());
        drained();
        if reached == Reached::Deleted {
            // Another program's change, which the watch tells.
            std::fs::remove_file(&target)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            until("the watch telling the file gone", || {
                document.externally_modified()
            });
        }
        filled(&place.filler);
        Self {
            window,
            page,
            document,
            target,
            opened,
            place,
            _drafts: drafts,
        }
    }

    /// The person's Save, its result.
    fn save_by_hand(&self) -> Result<(), glib::Error> {
        let document = self.document.clone();
        completed("the save", async move { document.save(None).await })
    }

    /// The save the document makes by itself, its result.
    fn saved_by_itself(&self) -> Result<(), glib::Error> {
        let document = self.document.clone();
        completed("the save by itself", async move {
            document.save_automatically().await
        })
    }

    /// The text as the saver writes it, its last line ended.
    fn whole(&self) -> Vec<u8> {
        self.document.saved_text().into_bytes()
    }

    /// The file's bytes as they are now.
    fn on_disk(&self) -> Vec<u8> {
        std::fs::read(&self.target).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The stamp of the file the person opened, as it is now.
    fn stamp_now(&self) -> Option<String> {
        let file = gio::File::for_path(&self.opened);
        completed(
            "the file's stamp",
            async move { document::stamp(&file).await },
        )
    }

    /// Room made again: the filler gone.
    fn room_made(&self) {
        std::fs::remove_file(&self.place.filler)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// The person's Save on the full room, which fails with the disk's
    /// error, and the file as the failed write left it: cut where GIO
    /// writes it in place -- a part of the person's text at its start --,
    /// as it was where GIO writes beside it, and what the room took of a
    /// file made anew.
    fn failed_on_full_room(&self, reached: Reached) {
        let failure = self
            .save_by_hand()
            .expect_err("a save onto a full disk succeeded");
        assert!(
            failure.matches(gio::IOErrorEnum::NoSpace),
            "the save failed otherwise: {}",
            atomos_error::said(&failure)
        );
        let disk = self.on_disk();
        if reached == Reached::Plainly {
            assert_eq!(
                disk,
                old_text(),
                "the file written beside was moved over it"
            );
        } else {
            // A part of the text at most -- of a file made anew, what the
            // room took, here none.
            let whole = self.whole();
            assert!(
                whole.starts_with(&disk) && disk.len() < whole.len(),
                "the failed write left {} bytes, no part of the text",
                disk.len()
            );
            assert!(
                reached == Reached::Deleted || disk.starts_with(b"NEU NEU "),
                "the failed write did not cut the file: {} bytes",
                disk.len()
            );
        }
        assert!(
            self.document.is_modified(),
            "the failed save marked the text saved"
        );
    }

    /// The state after the editor's own failed write: the stamp kept is the
    /// file's as the failure left it, so that neither the watch nor the
    /// next save takes the cut for another program's; the text unsaved,
    /// and the info bar in no state -- no Discard Changes and Reload.
    fn holds_own_failure(&self) {
        assert_eq!(
            self.document.stamp(),
            self.stamp_now(),
            "the stamp kept is not the file's after the failed write"
        );
        drained();
        assert!(!self.document.externally_modified());
        assert!(!self.document.overwrite_refused());
        assert!(
            !info_bar_revealed(&self.page),
            "an info bar over the failed save"
        );
        assert!(!reload_offered(&self.page));
    }
}

impl Drop for FullRoom {
    fn drop(&mut self) {
        self.window.destroy();
    }
}

/// A case's folder of the room and the room's filler, taken away however
/// the case ends -- made before the first step that may fail: the filler
/// first, so that the next case has its room, then the folder, made
/// writable again so that its files can go.
struct RoomPlace {
    /// The case's folder made read-only, where the case asks it: dropped
    /// before the folder, which has its mode back by then.
    read_only: Option<ReadOnly>,
    /// The case's folder, of a name of its own.
    folder: tempfile::TempDir,
    /// The file that fills the room.
    filler: PathBuf,
}

impl Drop for RoomPlace {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.filler);
        self.read_only = None;
    }
}

/// Asserts that the test holds no capability by which it would write where
/// a person may not: a folder made read-only in `room` refuses a file made
/// in it, which a held `CAP_DAC_OVERRIDE` would let be made -- and the case
/// of the unwritable folder pass whatever the editor did.
fn unwritable_folder_refuses(room: &Path) {
    let probe = tempfile::Builder::new()
        .prefix("probe")
        .tempdir_in(room)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let read_only = ReadOnly::of([probe.path().to_owned()])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let made = std::fs::write(probe.path().join("file"), b"");
    drop(read_only);
    drop(probe);
    assert!(
        made.as_ref()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied),
        "a folder made read-only took a file: {made:?}"
    );
}

/// Fills the room with the file `filler` until the kernel says it is full.
fn filled(filler: &Path) {
    let mut file = std::fs::File::create(filler)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let page = [0_u8; 4096];
    let full = loop {
        if let Err(error) = file.write_all(&page) {
            break error;
        }
    };
    assert_eq!(
        full.kind(),
        std::io::ErrorKind::StorageFull,
        "{}",
        atomos_error::said(&full)
    );
}

/// Verifies: roadmap M22.785 (clarity round 68, V68-2). Technique: state
/// transition -- a failed write onto a full disk, room made, the person's
/// Save again -- for each way GIO writes a file. Oracle: specification (the
/// file's bytes the whole text after the second Save; the document's stamp,
/// state and info bar between).
///
/// A Save that fails on a full disk leaves the text unsaved and blames no
/// other program; once there is room, the next Save writes the whole text
/// and is not refused.
fn written_whole_with_room(reached: Reached) {
    let room = FullRoom::made(reached);
    room.failed_on_full_room(reached);
    room.holds_own_failure();
    room.room_made();
    room.save_by_hand()
        .unwrap_or_else(|error| panic!("the Save with room again: {}", atomos_error::said(&error)));
    assert_eq!(
        room.on_disk(),
        room.whole(),
        "the Save did not write the whole text"
    );
    assert!(!room.document.is_modified());
    assert_eq!(room.document.stamp(), room.stamp_now());
    assert!(!info_bar_revealed(&room.page));
}

/// Verifies: roadmap M22.785 and M22.737 (clarity round 68, V68-2).
/// Technique: state transition -- a failed
/// write onto a full disk, room made, another program's write into the
/// file, two Saves by hand and one save by itself. Oracle: specification
/// (the file's bytes the other program's after the third; each save
/// refused, the info bar saying so).
///
/// The stamp the failed write left is the one the watch and the next save
/// compare the file with: another program's change after it is told, and
/// not saved over.
fn refused_after_foreign_change(reached: Reached) {
    let room = FullRoom::made(reached);
    room.failed_on_full_room(reached);
    room.holds_own_failure();
    room.room_made();
    second_write(&room.target);
    until("the watch telling the change", || {
        room.document.externally_modified()
    });
    let saves: [(SaveOf, &str); 3] = [
        (FullRoom::save_by_hand, "the first Save"),
        (FullRoom::save_by_hand, "the second Save"),
        (FullRoom::saved_by_itself, "the save by itself"),
    ];
    for (save, by) in saves {
        let refused = save(&room).expect_err(by);
        assert!(
            refused.matches(sourceview5::FileSaverError::ExternallyModified),
            "{by} failed otherwise: {}",
            atomos_error::said(&refused)
        );
    }
    assert_eq!(
        room.on_disk(),
        SECOND_WRITER,
        "written over the other program's"
    );
    assert!(room.document.is_modified());
    assert!(room.document.overwrite_refused());
    assert!(refusal_said(&room.page), "the refusal is not said");
    assert!(reload_offered(&room.page));
}

/// Verifies: roadmap M22.785, its rule that only a failed write of the
/// document's own file is taken for the document's own change. Technique:
/// state transition -- a Save As to another name failing on a full disk,
/// room made, the person's Save to the document's own file. Oracle:
/// specification (the stamp kept the own file's throughout; the own file's
/// bytes the whole text).
///
/// A failed write of another file leaves the stamp of the document's own,
/// whose Save then writes the whole text, unrefused.
fn save_as_failed_elsewhere() {
    let room = FullRoom::made(Reached::Plainly);
    let kept = room.document.stamp();
    assert_eq!(kept, room.stamp_now());
    let elsewhere = gio::File::for_path(room.place.folder.path().join("elsewhere.txt"));
    let document = room.document.clone();
    let failure = completed("the Save As", async move {
        document.save(Some(&elsewhere)).await
    })
    .expect_err("a Save As onto a full disk succeeded");
    assert!(
        failure.matches(gio::IOErrorEnum::NoSpace),
        "the Save As failed otherwise: {}",
        atomos_error::said(&failure)
    );
    assert_eq!(
        room.document.stamp(),
        kept,
        "the stamp of another file kept"
    );
    assert_eq!(room.on_disk(), old_text());
    room.room_made();
    room.save_by_hand()
        .unwrap_or_else(|error| panic!("the Save to the own file: {}", atomos_error::said(&error)));
    assert_eq!(room.on_disk(), room.whole());
    assert!(!room.document.overwrite_refused());
}

/// The page's info bar: the revealer that holds Discard Changes and
/// Reload, and whether it shows the bar.
fn info_bar_revealed(page: &Page) -> bool {
    widgets_under(page.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Revealer>().ok())
        .find(|revealer| reload_button_under(revealer.upcast_ref()).is_some())
        .unwrap_or_else(|| panic!("the page has no info bar"))
        .reveals_child()
}

/// Whether Discard Changes and Reload is offered: shown on the page, the
/// bar revealed.
fn reload_offered(page: &Page) -> bool {
    info_bar_revealed(page)
        && reload_button_under(page.upcast_ref()).is_some_and(|button| button.is_mapped())
}

/// Whether the info bar says that a save was refused over another
/// program's change.
fn refusal_said(page: &Page) -> bool {
    widgets_under(page.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .any(|label| {
            label.is_mapped()
                && label.label().as_str()
                    == "Your changes were not saved: another program changed the file since you opened or saved it."
        })
}

/// The button of the page's action `page.discard-changes` -- Discard
/// Changes and Reload -- under `root`, if any.
fn reload_button_under(root: &gtk::Widget) -> Option<gtk::Button> {
    widgets_under(root)
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.action_name().as_deref() == Some("page.discard-changes"))
}

/// Every widget under `root`, depth first.
fn widgets_under(root: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut found = Vec::new();
    let mut child = root.first_child();
    while let Some(widget) = child {
        child = widget.next_sibling();
        found.extend(widgets_under(&widget));
        found.push(widget);
    }
    found
}
