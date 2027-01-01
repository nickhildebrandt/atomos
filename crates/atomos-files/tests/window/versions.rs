// SPDX-License-Identifier: GPL-3.0-or-later

//! Earlier versions of a file in Files's window (roadmap M22.23): offered
//! in the context menus where the folder shown lies on a dataset of the
//! person's own, and nowhere else; the dialog listing them by day, each
//! time labelled, its tree in English and German, what it says of the
//! backup's keeping -- daily, weekly, not taken, no backup -- and where
//! there are none; a copy of a version saved beside the file, named by its
//! moment, and a version restored to the file's place, the restore undone
//! in one step; Restore withheld, and why said, where the person's trash
//! does not take the file now, and from a folder's version; a folder's version
//! browsed read-only, copies of a deleted file and of one there now saved
//! where its folder is now; a file's version opened in its app and kept
//! out of Recent; a restore that stops; the question before deleting for
//! good saying whether the folder's versions keep what is deleted; and
//! each action guarded where it has nothing to act on.
//!
//! The dataset is a folder of the test's own laid out as ZFS shows one --
//! its snapshots beneath `.zfs/snapshot`, a file that did not change since
//! the snapshot before the same object -- with a mount table of its own
//! that says it is a ZFS dataset. That ZFS shows its snapshots so is the
//! booted desktop's case (crates/atomos-cli, the desktop acceptance's
//! earlier versions).

#![expect(
    clippy::disallowed_types,
    reason = "a test reads the stacks of an app's templates (rulebook R20.8)"
)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use adw::prelude::*;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::activation::App;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{accessibility, translations};
use atomos_files::application::{self, Machine};
use atomos_files::versions_dialog::VersionsDialog;
use atomos_files::window::Window;
use atomos_files_model::location::Location;
use atomos_files_model::trash;
use atomos_files_model::versions::SNAPSHOTS;

use super::operations::{VIEWER, answered, apps, ended, undone};
use super::{
    act, aged, browser_of, descendants, dialog, dismissed, enabled, golden, loaded, part, said,
    scratch, select, toasted, until, went, window_in,
};

/// The moments the tests take their snapshots at, oldest first.
const MOMENTS: [&str; 2] = ["20261220T020000Z", "20261221T020000Z"];

/// The tests of this module.
pub(crate) fn version_tests() -> Vec<Test> {
    vec![
        Test::new(
            "earlier_versions_are_offered_only_where_a_dataset_of_the_person_s_keeps_them",
            versions_offered,
        ),
        Test::new(
            "earlier_versions_are_listed_by_day_saved_as_a_copy_and_restored_to_the_file_s_place",
            listed,
        ),
        Test::new("earlier_versions_are_shown_in_german", versions_in_german),
        Test::new(
            "restore_is_offered_only_for_a_file_s_version_the_home_trash_takes_and_else_why_is_shown",
            restore_offered,
        ),
        Test::new(
            "a_file_without_earlier_versions_says_what_the_backup_keeps",
            none,
        ),
        Test::new(
            "a_folder_s_version_is_browsed_read_only_and_copies_of_it_saved_by_their_moment",
            browsed,
        ),
        Test::new(
            "deleting_for_good_says_whether_the_folder_s_versions_keep_it",
            deleted_for_good,
        ),
        Test::new(
            "each_act_on_a_version_is_titled_by_the_act_and_the_moment_and_a_failed_copy_shown_in_a_toast",
            acts_titled,
        ),
        Test::new(
            "an_earlier_version_of_a_file_opens_in_its_app_and_is_not_kept_in_recent",
            version_opened,
        ),
        Test::new(
            "a_restore_that_stops_says_why_and_keeps_the_file_now",
            restore_stopped,
        ),
        Test::new(
            "the_actions_of_earlier_versions_do_nothing_where_they_have_nothing_to_act_on",
            nothing_to_act_on,
        ),
    ]
}

/// A dataset of the test's own: a scratch folder whose `home` is a ZFS
/// dataset by the mount table beside it.
struct Dataset {
    /// The scratch folder, in the harness's home folder: on the file
    /// system of the person's trash, as a home dataset is, so that Restore
    /// may put the file in the trash.
    scratch: tempfile::TempDir,
}

impl Dataset {
    /// A dataset with `report.txt` saved twice between two snapshots and
    /// once since, and `Documents/gone.txt` deleted after the first; in the
    /// harness's home folder.
    fn laid_out() -> Self {
        Self::laid_out_in(&glib::home_dir())
    }

    /// [`Dataset::laid_out`], in `base`.
    fn laid_out_in(base: &Path) -> Self {
        let dataset = Self {
            scratch: tempfile::Builder::new()
                .prefix("versions-")
                .tempdir_in(base)
                .unwrap_or_else(|error| panic!("{}", said(&error))),
        };
        std::fs::create_dir(dataset.root()).unwrap_or_else(|error| panic!("{}", said(&error)));
        let id = atomos_syscall::fs::statx(
            atomos_syscall::fs::CWD,
            dataset.root().as_path(),
            atomos_syscall::fs::AtFlags::SYMLINK_NOFOLLOW,
            atomos_syscall::fs::StatxFlags::MNT_ID,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .stx_mnt_id;
        std::fs::write(
            dataset.table(),
            format!(
                "{id} 1 0:42 / {} rw,relatime shared:1 - zfs pool/ada rw\n",
                dataset.root().display()
            ),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        dataset.save("report.txt", "first draft\n");
        dataset.save("Documents/gone.txt", "deleted since\n");
        dataset.save("Documents/stays.txt", "still here\n");
        dataset.snapshot(MOMENTS[0]);
        dataset.save("report.txt", "second draft, longer\n");
        std::fs::remove_file(dataset.at("Documents/gone.txt"))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        dataset.snapshot(MOMENTS[1]);
        dataset.save("report.txt", "now\n");
        dataset
    }

    /// The dataset's root.
    fn root(&self) -> PathBuf {
        self.scratch.path().join("home")
    }

    /// Its mount table.
    fn table(&self) -> PathBuf {
        self.scratch.path().join("mountinfo")
    }

    /// Where the backup's files lie: none until [`Dataset::backed_up`].
    fn backup(&self) -> PathBuf {
        self.scratch.path().join("backup")
    }

    /// The machine's backup set up to take a snapshot of the dataset every
    /// `every` days, as the backup module writes its files; `taken` false,
    /// a backup that takes another dataset of the pool and not this one.
    fn backed_up(&self, every: u64, taken: bool) {
        let datasets = self.backup().join("datasets");
        std::fs::create_dir_all(&datasets).unwrap_or_else(|error| panic!("{}", said(&error)));
        std::fs::write(
            self.backup().join("settings"),
            format!("machine=files\nkeep=90\nevery={every}\nhub=10.9.0.2\n"),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        let listed = if taken { "ada" } else { "srv" };
        std::fs::write(
            datasets.join("pool"),
            format!("{listed} {} pool\n", self.root().display()),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    }

    /// The place `name` beneath the root.
    fn at(&self, name: &str) -> PathBuf {
        self.root().join(name)
    }

    /// Writes `content` to `name` as an editor saves, a new object, its
    /// modification the tests' one time.
    fn save(&self, name: &str, content: &str) {
        let path = self.at(name);
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder).unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        let fresh = path.with_extension("saving");
        std::fs::write(&fresh, content).unwrap_or_else(|error| panic!("{}", said(&error)));
        aged(&fresh);
        atomos_syscall_process::replacement::moved(
            atomos_syscall_process::replacement::Name::path(&fresh),
            atomos_syscall_process::replacement::Name::path(&path),
            atomos_syscall_process::replacement::Existing::Replaced,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    }

    /// Takes the snapshot of `moment`: folders made anew, files the same
    /// objects as the dataset's.
    fn snapshot(&self, moment: &str) {
        let taken = self.root().join(SNAPSHOTS).join(format!("atomos-{moment}"));
        std::fs::create_dir_all(&taken).unwrap_or_else(|error| panic!("{}", said(&error)));
        shared(&self.root(), &taken);
    }

    /// A window of Files over `folder` of the dataset, reading its table.
    fn window(&self, folder: &str) -> Window {
        let machine = Machine {
            decode_helper: super::decode_helper_path(),
            mount_table: self.table(),
            installed: super::fixture("file-actions"),
            backup: self.backup(),
            clock: super::clock(),
        };
        let window = Window::new(
            &super::registered(),
            &super::fresh_settings(),
            &super::history(),
            &machine,
            Location::Folder(self.at(folder)),
        );
        atomos_desktop_testkit::picture::presented(&window)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        loaded(&window);
        window
    }
}

/// Every file beneath `from` but the snapshots linked at its place beneath
/// `to`, every folder made.
fn shared(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap_or_else(|error| panic!("{}", said(&error))) {
        let entry = entry.unwrap_or_else(|error| panic!("{}", said(&error)));
        if entry.file_name() == ".zfs" {
            continue;
        }
        let there = to.join(entry.file_name());
        if entry.path().is_dir() {
            std::fs::create_dir(&there).unwrap_or_else(|error| panic!("{}", said(&error)));
            shared(&entry.path(), &there);
        } else {
            atomos_testkit::links::hard(entry.path(), &there)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
        }
    }
}

/// The versions dialog `window` shows, once its versions are read.
fn versions_dialog(window: &Window) -> VersionsDialog {
    let shown: VersionsDialog = dialog(window);
    let pages: adw::ViewStack = part(&shown, "pages");
    until("the versions read", || {
        pages.visible_child_name().as_deref() != Some("loading")
    });
    shown
}

/// The dialog's rows, newest first.
fn action_rows(shown: &VersionsDialog) -> Vec<adw::ActionRow> {
    let mut found: Vec<adw::ActionRow> = descendants(shown.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<adw::ActionRow>().ok())
        .collect();
    // Depth first, children before their parents: each group's rows come
    // in their order, the groups in theirs.
    found.sort_by(|one, other| {
        let (one, other) = (
            one.compute_point(shown, &gtk::graphene::Point::zero()),
            other.compute_point(shown, &gtk::graphene::Point::zero()),
        );
        one.map(|point| point.y())
            .partial_cmp(&other.map(|point| point.y()))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    found
}

/// The rows of the dialog, newest first: each title and subtitle.
fn rows(shown: &VersionsDialog) -> Vec<(String, String)> {
    action_rows(shown)
        .into_iter()
        .map(|row| {
            (
                row.title().to_string(),
                row.subtitle().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

/// The buttons of a row, in their order.
fn buttons_of(row: &adw::ActionRow) -> Vec<gtk::Button> {
    descendants(row.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .collect()
}

/// The labels of the buttons of each row of the dialog, newest first.
fn buttons_offered(shown: &VersionsDialog) -> Vec<Vec<String>> {
    action_rows(shown)
        .iter()
        .map(|row| {
            buttons_of(row)
                .iter()
                .map(|button| button.label().map_or_default(String::from))
                .collect()
        })
        .collect()
}

/// Presses the button labelled `label` in the dialog's row at `place`,
/// newest first.
#[track_caller]
fn pressed(shown: &VersionsDialog, place: usize, label: &str) {
    let row = action_rows(shown)
        .into_iter()
        .nth(place)
        .unwrap_or_else(|| panic!("no row {place}"));
    let button = buttons_of(&row)
        .into_iter()
        .find(|button| button.label().is_some_and(|text| text == label))
        .unwrap_or_else(|| panic!("no button {label} in row {place}"));
    button.emit_clicked();
}

/// The moments of [`MOMENTS`] -- the 20th and 21st of December 2026, 02:00
/// UTC -- as Files writes them by the tests' clock, in UTC
/// (`super::clock`), whatever zone the harness gives the process: by both
/// their names, their date and time and their name on the command line
/// (roadmap M22.352). Written out here, never by a formatter, so that a
/// wrong layout fails (review finding 6, the coordinator's ruling of
/// 2026-12-28).
const KEPT: [&str; 2] = [
    "December 20 2026, 02\u{2236}00 (20261220T020000Z)",
    "December 21 2026, 02\u{2236}00 (20261221T020000Z)",
];

/// The time of day of each of [`KEPT`].
const AT: &str = "02\u{2236}00";

/// The stamps a copy of a version of each of [`KEPT`] is named by.
const STAMPS: [&str; 2] = ["2026-12-20 02-00", "2026-12-21 02-00"];

/// The first of [`KEPT`] and the days of both in German, by the notation's
/// German catalogue: the day before the month, the moment's two names
/// joined as English joins them.
const GERMAN: (&str, [&str; 2]) = (
    "20. Dezember 2026, 02\u{2236}00 (20261220T020000Z)",
    ["20. Dezember 2026", "21. Dezember 2026"],
);

/// The dialog's tree, its scratch folder written `<scratch>`; where
/// `masked`, the first moment and each day written by what it is: the
/// German tree, whose words are the notation's German catalogue's.
fn tree_of(shown: &VersionsDialog, dataset: &Dataset, masked: bool) -> String {
    let mut tree =
        accessibility::tree(shown).replace(&*dataset.scratch.path().to_string_lossy(), "<scratch>");
    if masked {
        let (first, days) = GERMAN;
        for (written, mask) in [
            (first.escape_default().to_string(), "<first moment>"),
            (format!("\"{}\"", days[0]), "<first day>"),
            (format!("\"{}\"", days[1]), "<second day>"),
        ] {
            assert!(
                tree.contains(&written),
                "{written} is not in the tree:\n{tree}"
            );
            tree = tree.replace(&written, mask);
        }
    }
    tree
}

/// Offered where the dataset is the person's: on a file and on the
/// folder shown, the root's versions with nothing to copy them back by;
/// not where the mount table says no ZFS dataset, as the tests' own table
/// says of every folder.
fn versions_offered() {
    let dataset = Dataset::laid_out();
    let window = dataset.window("");
    assert!(enabled(&window, "win.folder-versions"));
    assert!(!enabled(&window, "win.versions"), "nothing is selected");
    select(&window, &["report.txt"]);
    assert!(enabled(&window, "win.versions"));
    select(&window, &["report.txt", "Documents"]);
    assert!(!enabled(&window, "win.versions"), "one item at a time");
    assert!(!enabled(&window, "win.restore-version"));
    assert!(!enabled(&window, "win.current-folder"));
    let banner: adw::Banner = part(&window, "version_banner");
    assert!(!banner.is_revealed());
    // The dataset's root: its versions are browsed alone, never copied
    // back whole, which has no folder of the dataset's to go to -- each
    // row says what activating it does, and that it is only shown.
    act(&window, "win.folder-versions", None);
    let shown = versions_dialog(&window);
    let shown_whole = "Shown whole, never copied back: save copies of what you need from it";
    assert_eq!(
        rows(&shown),
        [
            (
                format!("Show Folder as It Was at {AT}"),
                format!("2 items \u{b7} {shown_whole}")
            ),
            (
                format!("Show Folder as It Was at {AT}"),
                format!("2 items \u{b7} {shown_whole}")
            ),
        ]
    );
    let rows = action_rows(&shown);
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert!(
            descendants(row.upcast_ref())
                .into_iter()
                .all(|widget| widget.downcast::<gtk::Button>().is_err()),
            "a root's version offers a button"
        );
    }
    dismissed(&window);
    window.destroy();
    let elsewhere = scratch("unkept-");
    std::fs::write(elsewhere.path().join("a.txt"), "a")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_in(elsewhere.path());
    select(&window, &["a.txt"]);
    for action in ["win.versions", "win.folder-versions", "win.restore-version"] {
        assert!(!enabled(&window, action), "{action}");
    }
    window.destroy();
}

/// The newest version of `shown` has the focus, Tab leading into its
/// buttons, and every button is named for assistive technology and has no
/// access key.
fn reachable(window: &Window, shown: &VersionsDialog) {
    assert_eq!(
        gtk::prelude::RootExt::focus(window),
        action_rows(shown)
            .first()
            .map(|row| row.clone().upcast::<gtk::Widget>())
    );
    for row in action_rows(shown) {
        for button in buttons_of(&row) {
            assert!(
                !button.uses_underline(),
                "{:?} has an access key",
                button.label()
            );
            assert!(gtk::test_accessible_has_property(
                &button,
                gtk::AccessibleProperty::Label
            ));
        }
    }
}

/// The versions of a file listed by day, newest first, each by the time it
/// was kept and when it was changed, written out with their words, below
/// what the backup keeps -- daily, each staying at least 14 days -- and when
/// the oldest was kept; the tree named whole, each row's buttons without
/// an access key -- GTK cycles between widgets that share one instead of
/// pressing one -- and named for assistive technology, the newest row
/// focused so that Tab leads into its buttons. Saved as a copy, the
/// version is beside the file, named by the moment it was kept at, and
/// nothing else is changed; restored, the file now is in the trash and the
/// version at its place, undone in one step as decision 0362 records since
/// its amendment of 2026-12-28: the file now back, the version's copy in
/// the trash. The oracle of every step is the bytes of each
/// file before and after.
fn listed() {
    let dataset = Dataset::laid_out();
    dataset.backed_up(1, true);
    let window = dataset.window("");
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    assert_eq!(
        rows(&shown),
        [
            (
                format!("Kept at {AT}"),
                "21\u{a0}B \u{b7} Changed March 1 2024".to_owned()
            ),
            (
                format!("Kept at {AT}"),
                "12\u{a0}B \u{b7} Changed March 1 2024".to_owned()
            ),
        ]
    );
    let page: adw::PreferencesPage = part(&shown, "versions_page");
    assert_eq!(
        page.description().as_str(),
        format!(
            "A version is kept once a day. Each stays at least 14 days. The oldest was kept on \
             {}.",
            KEPT[0]
        )
    );
    accessibility::compare(
        &tree_of(&shown, &dataset, false),
        &golden("versions", "tree.txt"),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(accessibility::unnamed(&shown), Vec::<String>::new());
    assert_eq!(
        buttons_offered(&shown),
        [["Save a Copy", "Restore"], ["Save a Copy", "Restore"]]
    );
    reachable(&window, &shown);
    let before = files_of(&dataset.root());
    pressed(&shown, 0, "Save a Copy");
    let copy = dataset.at(&format!("report ({}).txt", STAMPS[1]));
    until("a copy of the version saved beside the file", || {
        std::fs::read(&copy).is_ok_and(|bytes| bytes == b"second draft, longer\n")
    });
    ended();
    let after = files_of(&dataset.root());
    for (path, bytes) in &before {
        assert_eq!(after.get(path), Some(bytes), "{} changed", path.display());
    }
    assert_eq!(after.len(), before.len() + 1);
    until("the dialog closes", || window.visible_dialog().is_none());
    std::fs::remove_file(&copy).unwrap_or_else(|error| panic!("{}", said(&error)));
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    let before = files_of(&dataset.root());
    pressed(&shown, 1, "Restore");
    until("the version put in the file's place", || {
        std::fs::read(dataset.at("report.txt")).is_ok_and(|bytes| bytes == b"first draft\n")
    });
    ended();
    let after = files_of(&dataset.root());
    for (path, bytes) in &before {
        if *path != dataset.at("report.txt") {
            assert_eq!(after.get(path), Some(bytes), "{} changed", path.display());
        }
    }
    assert_eq!(after.len(), before.len());
    let trash = super::person_trash();
    let trashed = || {
        trash
            .list(usize::MAX)
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .entries
            .into_iter()
            .find(|entry| entry.original == Some(dataset.at("report.txt")))
    };
    let in_trash = trashed().unwrap_or_else(|| panic!("the file now is not in the trash"));
    assert_eq!(std::fs::read(in_trash.file()).unwrap_or_default(), b"now\n");
    // One undo, asking nothing: the file now back at its place, the
    // version's copy in the trash in its stead -- never deleted for good.
    undone(&window);
    assert!(window.visible_dialog().is_none(), "the undo asked");
    assert_eq!(files_of(&dataset.root()), before);
    let in_trash = trashed().unwrap_or_else(|| panic!("the copy is not in the trash"));
    assert_eq!(
        std::fs::read(in_trash.file()).unwrap_or_default(),
        b"first draft\n"
    );
    window.destroy();
}

/// Every file beneath `root` but the snapshots, with its bytes.
fn files_of(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut found = std::collections::BTreeMap::new();
    for entry in std::fs::read_dir(root).unwrap_or_else(|error| panic!("{}", said(&error))) {
        let entry = entry.unwrap_or_else(|error| panic!("{}", said(&error)));
        if entry.file_name() == ".zfs" {
            continue;
        }
        if entry.path().is_dir() {
            found.extend(files_of(&entry.path()));
        } else {
            found.insert(
                entry.path(),
                std::fs::read(entry.path()).unwrap_or_else(|error| panic!("{}", said(&error))),
            );
        }
    }
    found
}

/// Restore is offered only where it can put the file now in the person's
/// trash and a file in its place: not where the file now lies on another
/// file system than the data directory whose top directory keeps no trash
/// -- a folder of the person's that is a dataset of its own, mounted
/// nowhere the window's mount table names, where the page says why only a
/// copy can be saved -- nor for a version that was a folder where the file
/// now is a file, nor for a file's version where a folder is now; Save a
/// Copy is offered in each.
fn restore_offered() {
    // Under /dev/shm, a file system other than the harness's home's: never
    // the target's directory nor the system's temporary directory, which
    // holds the home, since on a host the two lie on one file system, as
    // the release host's do (§5d rule 31).
    let dataset = Dataset::laid_out_in(Path::new("/dev/shm"));
    let device = |path: &Path| {
        std::os::unix::fs::MetadataExt::dev(
            &std::fs::metadata(path).unwrap_or_else(|error| panic!("{}", said(&error))),
        )
    };
    assert_ne!(
        device(&dataset.root()),
        device(&glib::home_dir()),
        "the precondition: {} lies on a file system other than the harness's home, {}",
        dataset.root().display(),
        glib::home_dir().display()
    );
    let window = dataset.window("");
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    assert_eq!(buttons_offered(&shown), [["Save a Copy"], ["Save a Copy"]]);
    let page: adw::PreferencesPage = part(&shown, "versions_page");
    assert_eq!(
        page.description().as_str(),
        format!(
            "This computer has no backup set up now: no new version is kept, and these are not \
             removed. The oldest was kept on {}. The Trash takes no files from this location, \
             so only a copy can be saved.",
            KEPT[0]
        )
    );
    dismissed(&window);
    window.destroy();
    let dataset = Dataset::laid_out();
    let swapped = kept_in(&dataset, 0, "swapped");
    std::fs::create_dir(&swapped).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(swapped.join("inner.txt"), "inner\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    dataset.save("swapped", "a file now\n");
    let window = dataset.window("");
    select(&window, &["swapped"]);
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    assert_eq!(rows(&shown).len(), 1);
    assert_eq!(buttons_offered(&shown), [["Save a Copy"]]);
    dismissed(&window);
    // And a file's version where the place is a folder now: the folder is
    // not put in the trash for a file.
    std::fs::write(kept_in(&dataset, 0, "turned"), "a file then\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::create_dir(dataset.at("turned")).unwrap_or_else(|error| panic!("{}", said(&error)));
    atomos_files::versions_dialog::show(&window, dataset.at("turned"));
    let shown = versions_dialog(&window);
    assert_eq!(rows(&shown).len(), 1);
    assert_eq!(buttons_offered(&shown), [["Save a Copy"]]);
    dismissed(&window);
    window.destroy();
}

/// The dialog in German: its tree, by the German catalogue.
fn versions_in_german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_files::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::PROGRAM.translate_from(compiled.path());
    let dataset = Dataset::laid_out();
    dataset.backed_up(1, true);
    let window = dataset.window("");
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    let written = rows(&shown);
    let tree = tree_of(&shown, &dataset, true);
    let unnamed = accessibility::unnamed(&shown);
    dismissed(&window);
    window.destroy();
    application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    accessibility::compare(&tree, &golden("versions-german", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(unnamed, Vec::<String>::new());
    assert_eq!(
        written,
        [
            (
                format!("Aufbewahrt um {AT}"),
                "21\u{a0}B \u{b7} Ge\u{e4}ndert: 1. M\u{e4}rz 2024".to_owned()
            ),
            (
                format!("Aufbewahrt um {AT}"),
                "12\u{a0}B \u{b7} Ge\u{e4}ndert: 1. M\u{e4}rz 2024".to_owned()
            ),
        ]
    );
}

/// A file new since the last snapshot has none: the page says so, and
/// what the backup keeps, as its files say it -- a version daily or weekly
/// and each staying at least 14 days, none since the backup does not take
/// the dataset, none since the machine has no backup -- and when the
/// oldest was kept; where the backup takes the dataset and has kept
/// nothing yet, that too.
fn none() {
    let dataset = Dataset::laid_out();
    dataset.save("new.txt", "new\n");
    let oldest = format!("The oldest was kept on {}.", KEPT[0]);
    let said_of = |dataset: &Dataset, name: &str| {
        let window = dataset.window("");
        select(&window, &[name]);
        act(&window, "win.versions", None);
        let shown = versions_dialog(&window);
        let pages: adw::ViewStack = part(&shown, "pages");
        assert_eq!(pages.visible_child_name().as_deref(), Some("none"));
        let page: adw::StatusPage = part(&shown, "none_page");
        assert_eq!(page.title(), "No Earlier Versions");
        let said = page.description().map(String::from);
        dismissed(&window);
        window.destroy();
        said.unwrap_or_default()
    };
    // Snapshots of before, which no backup removes now.
    assert_eq!(
        said_of(&dataset, "new.txt"),
        format!(
            "This computer has no backup set up now: no new version is kept, and these are not \
             removed. {oldest}"
        )
    );
    dataset.backed_up(1, true);
    assert_eq!(
        said_of(&dataset, "new.txt"),
        format!("A version is kept once a day. Each stays at least 14 days. {oldest}")
    );
    dataset.backed_up(7, true);
    assert_eq!(
        said_of(&dataset, "new.txt"),
        format!("A version is kept once a week. Each stays at least 14 days. {oldest}")
    );
    dataset.backed_up(3, true);
    assert_eq!(
        said_of(&dataset, "new.txt"),
        format!("A version is kept every 3 days. Each stays at least 14 days. {oldest}")
    );
    dataset.backed_up(1, false);
    assert_eq!(
        said_of(&dataset, "new.txt"),
        format!(
            "The backup does not include this place now: no new version is kept, and these are \
             not removed. {oldest}"
        )
    );
    // Settings that name no interval where the list names the dataset:
    // nothing said of the backup, the journal told why.
    dataset.backed_up(1, true);
    std::fs::write(dataset.backup().join("settings"), "machine=files\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(said_of(&dataset, "new.txt"), oldest);
    // A dataset with no snapshot yet: none kept so far where the backup
    // includes it, and why none where it does not, or where there is no
    // backup -- and never why only a copy can be saved, where none can.
    let fresh = Dataset::laid_out_in(Path::new("/dev/shm"));
    std::fs::remove_dir_all(fresh.at(".zfs")).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        said_of(&fresh, "report.txt"),
        "This computer keeps earlier versions only where a backup is set up, and it has none."
    );
    fresh.backed_up(1, false);
    assert_eq!(
        said_of(&fresh, "report.txt"),
        "The backup does not include this place, so it keeps no versions of it."
    );
    fresh.backed_up(1, true);
    assert_eq!(
        said_of(&fresh, "report.txt"),
        "No version has been kept here yet. A version is kept once a day. Each stays at least \
         14 days."
    );
}

/// The folder's own versions, each row named for what activating it does,
/// the older holding a file deleted since; the older opened, the window
/// browses it read-only under a banner that says when it was kept; copies
/// of the deleted file and of one that is there now saved in the folder as
/// it is now -- the one under its own name, the other named by the moment
/// it was kept at, nothing else changed -- and the banner's button shows
/// that folder.
fn browsed() {
    let dataset = Dataset::laid_out();
    let window = dataset.window("Documents");
    act(&window, "win.folder-versions", None);
    let shown = versions_dialog(&window);
    // A folder's version is saved as a copy, never put in the folder's
    // place.
    assert_eq!(buttons_offered(&shown), [["Save a Copy"], ["Save a Copy"]]);
    assert_eq!(
        rows(&shown),
        [
            (
                format!("Show Folder as It Was at {AT}"),
                "1 item".to_owned()
            ),
            (
                format!("Show Folder as It Was at {AT}"),
                "2 items".to_owned()
            ),
        ]
    );
    let older = action_rows(&shown)
        .into_iter()
        .nth(1)
        .unwrap_or_else(|| panic!("no older row"));
    older.emit_activate();
    until("the version browsed", || {
        browser_of(&window)
            .folder()
            .is_some_and(|folder| folder.starts_with(dataset.at(SNAPSHOTS)))
    });
    loaded(&window);
    let banner: adw::Banner = part(&window, "version_banner");
    assert!(banner.is_revealed());
    assert_eq!(
        banner.title(),
        format!(
            "This folder as it was on {}. Its files are read-only.",
            KEPT[0]
        )
    );
    select(&window, &["gone.txt", "stays.txt"]);
    for (action, on) in [
        ("win.restore-version", true),
        ("win.copy", true),
        ("win.trash", false),
        ("win.rename", false),
        ("win.cut", false),
        ("win.versions", false),
        ("win.folder-versions", false),
        ("win.new-folder", false),
        ("win.paste", false),
    ] {
        assert_eq!(enabled(&window, action), on, "{action}");
    }
    let before = files_of(&dataset.root());
    act(&window, "win.restore-version", None);
    let stamped = dataset.at(&format!("Documents/stays ({}).txt", STAMPS[0]));
    until(
        "copies of the deleted file and of the one there saved",
        || {
            std::fs::read(dataset.at("Documents/gone.txt"))
                .is_ok_and(|bytes| bytes == b"deleted since\n")
                && std::fs::read(&stamped).is_ok_and(|bytes| bytes == b"still here\n")
        },
    );
    ended();
    let after = files_of(&dataset.root());
    for (path, bytes) in &before {
        assert_eq!(after.get(path), Some(bytes), "{} changed", path.display());
    }
    assert_eq!(after.len(), before.len() + 2);
    act(&window, "win.current-folder", None);
    loaded(&window);
    assert_eq!(browser_of(&window).folder(), Some(dataset.at("Documents")));
    assert!(!banner.is_revealed());
    assert!(enabled(&window, "win.new-folder"));
    assert!(enabled(&window, "win.paste"));
    // The directory of snapshots itself: no version, and read-only too --
    // a folder made or renamed there would be a snapshot made or renamed.
    browser_of(&window).go(Location::Folder(dataset.at(SNAPSHOTS)));
    loaded(&window);
    select(&window, &[&format!("atomos-{}", MOMENTS[0])]);
    for action in [
        "win.new-folder",
        "win.paste",
        "win.rename",
        "win.cut",
        "win.trash",
        "win.versions",
        "win.folder-versions",
        "win.restore-version",
    ] {
        assert!(!enabled(&window, action), "{action}");
    }
    assert!(!banner.is_revealed());
    window.destroy();
}

/// The question before deleting for good from the Trash says what is
/// lost, from the folder's versions: an item they keep as it is now stays
/// there at least until the day before the newest of them may be removed
/// -- the moment it was kept and the backup's 14 days, in the zone of the
/// tests' clock, written out (review finding 2) -- or with no day where
/// the backup does not include the dataset and removes none; an item
/// changed since stays only as it was then; an item none keeps cannot be
/// restored, nor one on a file system with no versions; of several,
/// whether all stay, or how many each and that the others cannot be
/// restored; and where the mount table cannot be read, that the versions
/// could not be read.
fn deleted_for_good() {
    let _ = std::fs::remove_dir_all(glib::user_data_dir().join("Trash"));
    let dataset = Dataset::laid_out();
    dataset.backed_up(1, true);
    dataset.save("Documents/also.txt", "also kept\n");
    dataset.save("Documents/changed.txt", "as kept\n");
    dataset.snapshot("20261222T020000Z");
    dataset.save("Documents/new.txt", "never kept\n");
    dataset.save("Documents/changed.txt", "changed since\n");
    let window = dataset.window("Documents");
    select(
        &window,
        &["stays.txt", "also.txt", "new.txt", "changed.txt"],
    );
    act(&window, "win.trash", None);
    ended();
    went(&window, Location::Trash);
    // The newest snapshot holding stays.txt and also.txt is the third, of
    // the 22nd of December 2026, 02:00 UTC, the zone of the tests' clock;
    // it may be removed 14 days later, on the 5th of January 2027 at about
    // that hour: the day before is the last named (review finding 2).
    let removed = "January 4 2027";
    let body = |names: &[&str]| {
        select(&window, names);
        act(&window, "win.delete", None);
        let question: adw::AlertDialog = dialog(&window);
        let said = question.body().to_string();
        answered(&window, "cancel");
        said
    };
    assert_eq!(
        body(&["stays.txt"]),
        format!("It stays in its folder's earlier versions at least until {removed}.")
    );
    assert_eq!(body(&["new.txt"]), "It cannot be restored.");
    assert_eq!(
        body(&["stays.txt", "also.txt"]),
        format!("They stay in their folders' earlier versions at least until {removed}.")
    );
    assert_eq!(
        body(&["stays.txt", "new.txt"]),
        format!(
            "1 of them stays in its folder's earlier versions at least until {removed}. The \
             others cannot be restored."
        )
    );
    assert_eq!(
        body(&["stays.txt", "also.txt", "new.txt"]),
        format!(
            "2 of them stay in their folders' earlier versions at least until {removed}. The \
             others cannot be restored."
        )
    );
    changed_said(&dataset, &body, removed);
    assert_eq!(
        body(&["stays.txt"]),
        "It stays in its folder's earlier versions."
    );
    assert_eq!(
        body(&["stays.txt", "also.txt"]),
        "They stay in their folders' earlier versions."
    );
    assert_eq!(
        body(&["stays.txt", "new.txt"]),
        "1 of them stays in its folder's earlier versions. The others cannot be restored."
    );
    // Settings that cannot be read: the day the backup would remove it at
    // the soonest, which holds whatever they say.
    dataset.backed_up(1, true);
    std::fs::write(dataset.backup().join("settings"), "machine=files\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        body(&["stays.txt"]),
        format!("It stays in its folder's earlier versions at least until {removed}.")
    );
    std::fs::remove_file(dataset.table()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        body(&["stays.txt"]),
        "The earlier versions could not be read."
    );
    window.destroy();
    unkept_said();
}

/// What the question before deleting for good says of files of a folder
/// no snapshot is taken of -- what the tests' own mount table says of
/// every folder -- one and several: that they cannot be restored.
fn unkept_said() {
    let elsewhere = tempfile::Builder::new()
        .prefix("unkept-")
        .tempdir_in(glib::home_dir())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for name in ["a.txt", "b.txt"] {
        std::fs::write(elsewhere.path().join(name), "a")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let window = window_in(elsewhere.path());
    select(&window, &["a.txt", "b.txt"]);
    act(&window, "win.trash", None);
    ended();
    went(&window, Location::Trash);
    select(&window, &["a.txt"]);
    act(&window, "win.delete", None);
    let question: adw::AlertDialog = dialog(&window);
    assert_eq!(question.body(), "It cannot be restored.");
    answered(&window, "cancel");
    select(&window, &["a.txt", "b.txt"]);
    act(&window, "win.delete", None);
    let question: adw::AlertDialog = dialog(&window);
    assert_eq!(question.body(), "They cannot be restored.");
    answered(&window, "agreed");
    ended();
    window.destroy();
}

/// What the question before deleting for good says of `changed.txt`, a
/// file changed since the newest snapshot that keeps it (review finding 1):
/// that it stays only as it was then, at least until `removed` where the
/// backup takes the dataset, and without a day once `dataset` is no longer
/// taken -- alone and among others, each `body` asks.
fn changed_said(dataset: &Dataset, body: &dyn Fn(&[&str]) -> String, removed: &str) {
    let then = "December 22 2026, 02\u{2236}00 (20261222T020000Z)";
    assert_eq!(
        body(&["changed.txt"]),
        format!(
            "It stays in its folder's earlier versions only as it was on {then}, at least until \
             {removed}: what changed since cannot be restored."
        )
    );
    assert_eq!(
        body(&["stays.txt", "changed.txt", "new.txt"]),
        format!(
            "1 of them stays in its folder's earlier versions at least until {removed}. 1 of \
             them stays in its folder's earlier versions only as it was when last kept, at least \
             until {removed}: what changed since cannot be restored. The others cannot be \
             restored."
        )
    );
    assert_eq!(
        body(&["changed.txt", "new.txt"]),
        format!(
            "1 of them stays in its folder's earlier versions only as it was when last kept, at \
             least until {removed}: what changed since cannot be restored. The others cannot be \
             restored."
        )
    );
    dataset.backed_up(1, false);
    assert_eq!(
        body(&["changed.txt"]),
        format!(
            "It stays in its folder's earlier versions only as it was on {then}: what changed \
             since cannot be restored."
        )
    );
    assert_eq!(
        body(&["changed.txt", "also.txt"]),
        "1 of them stays in its folder's earlier versions. 1 of them stays in its folder's \
         earlier versions only as it was when last kept: what changed since cannot be restored."
    );
}

/// What a person sees of each act while it runs, its operation's title,
/// says the act and the moment of the version; a copy that cannot be saved
/// -- its snapshot thinned while the dialog showed it -- says why and
/// saves nothing; and an undo of a copy asked of in a window closed while
/// the snapshots are read stays to be undone, the copy kept.
fn acts_titled() {
    let dataset = Dataset::laid_out();
    let window = dataset.window("");
    let history = window.history();
    let moment = |at: usize| KEPT[at];
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    assert_eq!(
        titled(|| pressed(&shown, 1, "Restore")),
        [format!(
            "Restoring \u{201c}report.txt\u{201d} as it was on {}",
            moment(0)
        )]
    );
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    assert_eq!(
        titled(|| pressed(&shown, 0, "Save a Copy")),
        [format!(
            "Saving a copy of \u{201c}report.txt\u{201d} as it was on {}",
            moment(1)
        )]
    );
    let copy = dataset.at(&format!("report ({}).txt", STAMPS[1]));
    assert!(copy.is_file());
    window.destroy();
    let window = dataset.window("Documents");
    act(&window, "win.folder-versions", None);
    action_rows(&versions_dialog(&window))
        .into_iter()
        .nth(1)
        .unwrap_or_else(|| panic!("no older row"))
        .emit_activate();
    until("the version browsed", || {
        browser_of(&window)
            .folder()
            .is_some_and(|folder| folder.starts_with(dataset.at(SNAPSHOTS)))
    });
    loaded(&window);
    select(&window, &["gone.txt", "stays.txt"]);
    assert_eq!(
        titled(|| act(&window, "win.restore-version", None)),
        [format!(
            "Saving copies of 2 items as they were on {}",
            moment(0)
        )]
    );
    window.destroy();
    // A copy whose version is gone: nothing saved, and why said.
    let window = dataset.window("");
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    std::fs::remove_file(kept_in(&dataset, 1, "report.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let before = files_of(&dataset.root());
    pressed(&shown, 0, "Save a Copy");
    ended();
    toasted(&window, "report.txt");
    assert_eq!(files_of(&dataset.root()), before);
    // The undo of the first copy, asked of, its window closed before the
    // question shows: given back to the history, the copy kept.
    while history.take_undo().is_some() {}
    history.record(atomos_files_model::undo::Record::Copied(vec![
        atomos_files_model::operation::Placed {
            from: kept_in(&dataset, 1, "report.txt"),
            to: copy.clone(),
        },
    ]));
    act(&window, "win.undo", None);
    window.destroy();
    drop(window);
    until("the undo given back", || !history.busy());
    assert!(copy.is_file(), "the copy deleted unasked");
    assert!(history.take_undo().is_some(), "the undo forgotten");
}

/// The titles of the operations that start while `act` runs, until every
/// one has ended.
fn titled(act: impl FnOnce()) -> Vec<String> {
    let operations = atomos_desktop_kit::operations::Operations::of(&super::registered())
        .unwrap_or_else(|| panic!("no operations"));
    let titles = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
    let handler = operations.connect_count_notify(glib::clone!(
        #[strong]
        titles,
        move |operations| {
            for operation in operations.writing() {
                let title = operation.title().clone();
                if !titles.borrow().contains(&title) {
                    titles.borrow_mut().push(title);
                }
            }
        }
    ));
    act();
    ended();
    operations.disconnect(handler);
    titles.take()
}

/// The version of `name` kept at moment `at` of [`MOMENTS`], where the
/// test's snapshot holds it.
fn kept_in(dataset: &Dataset, at: usize, name: &str) -> PathBuf {
    dataset
        .at(SNAPSHOTS)
        .join(format!("atomos-{}", MOMENTS[at]))
        .join(name)
}

/// A file's version, chosen in the dialog, opens in the app of its type as
/// any file -- asked of the test's own app by `Open` -- and is not kept in
/// Recent, where it would outlive its snapshot. A deleted file's versions
/// offer Save a Copy alone: there is nothing to put in the trash.
fn version_opened() {
    apps();
    let viewer = App::served(VIEWER).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dataset = Dataset::laid_out();
    let window = dataset.window("");
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    action_rows(&shown)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no row"))
        .emit_activate();
    until("the app is asked to open the version", || {
        !viewer.opened().is_empty()
    });
    let uri = gio::File::for_path(kept_in(&dataset, 1, "report.txt")).uri();
    let (uris, _) = viewer.opened().remove(0);
    assert_eq!(uris, [uri.to_string()]);
    assert!(!gtk::RecentManager::default().has_item(&uri));
    // A version thinned after the dialog listed it: its type unknown, said.
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    std::fs::remove_file(kept_in(&dataset, 0, "report.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    action_rows(&shown)
        .into_iter()
        .nth(1)
        .unwrap_or_else(|| panic!("no older row"))
        .emit_activate();
    toasted(&window, "There is no app installed for");
    atomos_files::versions_dialog::show(&window, dataset.at("Documents/gone.txt"));
    let shown = versions_dialog(&window);
    assert_eq!(buttons_offered(&shown), [["Save a Copy"]]);
    dismissed(&window);
    window.destroy();
}

/// A restore that cannot put the file now in the trash changes nothing;
/// one whose copy stops -- the snapshot thinned while the dialog showed its
/// version -- leaves the file now in the trash, whence it is brought back;
/// and one whose window closes runs to its end without it.
fn restore_stopped() {
    let dataset = Dataset::laid_out();
    let trash = super::person_trash();
    for folder in [trash.home().info(), trash.home().files()] {
        std::fs::create_dir_all(folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes and opens the trash's folders it just made"
    )]
    let mode = |path: &Path, bits: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    let window = dataset.window("");
    let now = || std::fs::read_to_string(dataset.at("report.txt")).ok();
    mode(&trash.home().info(), 0o500);
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    pressed(&versions_dialog(&window), 1, "Restore");
    ended();
    mode(&trash.home().info(), 0o755);
    assert_eq!(now().as_deref(), Some("now\n"));
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    std::fs::remove_file(kept_in(&dataset, 0, "report.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    pressed(&shown, 1, "Restore");
    ended();
    assert_eq!(now(), None);
    let entry = trash
        .list(usize::MAX)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .entries
        .into_iter()
        .find(|entry| entry.original == Some(dataset.at("report.txt")))
        .unwrap_or_else(|| panic!("the file now is not in the trash"));
    assert_eq!(
        std::fs::read_to_string(entry.file()).unwrap_or_default(),
        "now\n"
    );
    trash::delete(&entry).unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    dataset.save("report.txt", "again\n");
    let window = dataset.window("");
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    pressed(&versions_dialog(&window), 0, "Restore");
    window.destroy();
    drop(window);
    ended();
    assert_eq!(now().as_deref(), Some("second draft, longer\n"));
}

/// Each action of earlier versions, enabled where it has nothing to act on
/// -- a state gone stale -- does nothing: no dialog without one item or a
/// folder shown, nothing copied back or shown outside a version.
fn nothing_to_act_on() {
    let dataset = Dataset::laid_out();
    let window = dataset.window("");
    for action in ["win.versions", "win.restore-version", "win.current-folder"] {
        window.action_set_enabled(action, true);
        act(&window, action, None);
    }
    assert!(window.visible_dialog().is_none());
    assert_eq!(browser_of(&window).folder(), Some(dataset.root()));
    went(&window, Location::Recent);
    window.action_set_enabled("win.folder-versions", true);
    act(&window, "win.folder-versions", None);
    assert!(window.visible_dialog().is_none());
    window.destroy();
}
