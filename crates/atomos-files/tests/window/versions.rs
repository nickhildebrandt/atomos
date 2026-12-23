// SPDX-License-Identifier: GPL-3.0-or-later

//! Earlier versions of a file in Files's window (roadmap M22.23): offered
//! in the context menus where the folder shown lies on a dataset of the
//! person's own, and nowhere else; the dialog listing them by day, its
//! tree in English and German, what it says where there are none; a
//! version restored beside the file and put in its place, the replace
//! undone in two steps; Replace withheld where the home trash does not take
//! the file now and from a folder's version; a folder's version browsed
//! read-only, a deleted file in it copied back where its folder is now; a
//! file's version opened in its app and kept out of Recent; a replace that
//! stops; and each action guarded where it has nothing to act on.
//!
//! The dataset is a folder of the test's own laid out as ZFS shows one --
//! its snapshots beneath `.zfs/snapshot`, a file that did not change since
//! the snapshot before the same object -- with a mount table of its own
//! that says it is a ZFS dataset. That ZFS shows its snapshots so is the
//! booted desktop's case (crates/atomos-cli, the desktop acceptance's
//! earlier versions).

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use adw::prelude::*;
use atomos_desktop_kit::empty_state::{EmptyState, Kind};
use atomos_desktop_kit::program;
use atomos_desktop_testkit::activation::App;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{accessibility, translations};
use atomos_files::application::{self, Machine};
use atomos_files::versions_dialog::VersionsDialog;
use atomos_files::window::Window;
use atomos_files_model::location::Location;
use atomos_files_model::trash::Trash;
use atomos_files_model::versions::SNAPSHOTS;

use super::operations::{VIEWER, answered, apps, ended, undone};
use super::{
    act, aged, descendants, dialog, dismissed, enabled, golden, loaded, part, said, scratch,
    select, toasted, until, went, window_in,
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
            "earlier_versions_are_listed_by_day_restored_beside_the_file_and_put_in_its_place",
            listed,
        ),
        Test::new("earlier_versions_are_shown_in_german", versions_in_german),
        Test::new(
            "replace_is_offered_only_for_a_file_s_version_the_home_trash_takes",
            replace_offered,
        ),
        Test::new(
            "a_file_without_earlier_versions_says_since_when_they_are_kept",
            none,
        ),
        Test::new(
            "versions_that_cannot_be_read_are_shown_as_a_failure",
            unread,
        ),
        Test::new(
            "a_folder_s_version_is_browsed_read_only_and_a_deleted_file_copied_back",
            browsed,
        ),
        Test::new(
            "an_earlier_version_of_a_file_opens_in_its_app_and_is_not_kept_in_recent",
            version_opened,
        ),
        Test::new(
            "a_replace_that_stops_says_why_and_keeps_the_file_now",
            replace_stopped,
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
    /// system of the person's trash, as a home dataset is, so that Replace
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
                "{id} 1 0:42 / {} rw,relatime shared:1 - zfs pool/atomos-homes/ada rw\n",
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
            thumbnailer: super::thumbnailer_path(),
            mount_table: self.table(),
            installed: super::fixture("file-actions"),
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
            std::fs::hard_link(entry.path(), &there)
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

/// Moment `at` of [`MOMENTS`] -- the 20th or 21st of December 2026, 02:00
/// UTC -- in the local zone, written by GLib's `format`. The tests run in
/// whichever zone the gate gives them (CONTRIBUTING.md, the passes that
/// find flakes), so what they expect of a local time is placed in it.
fn local(at: usize, format: &str) -> String {
    let day = 20 + i32::try_from(at).unwrap_or_else(|error| panic!("{}", said(&error)));
    glib::DateTime::from_utc(2026, 12, day, 2, 0, 0.0)
        .and_then(|time| time.to_local())
        .and_then(|time| time.format(format))
        .map_or_else(|error| panic!("{}", said(&error)), String::from)
}

/// The dialog's tree, its scratch folder written `<scratch>` and each local
/// time and day of the moments by what it is: the golden holds the tree's
/// shape and names in every zone, the tests compare the times themselves.
fn tree_of(shown: &VersionsDialog, dataset: &Dataset) -> String {
    let mut tree =
        accessibility::tree(shown).replace(&*dataset.scratch.path().to_string_lossy(), "<scratch>");
    for (local, written) in [
        (local(0, "%A, %-e %B %Y, %R"), "<first moment>".to_owned()),
        (
            format!("\"{}\"", local(0, "%A, %-e %B %Y")),
            "<first day>".to_owned(),
        ),
        (
            format!("\"{}\"", local(1, "%A, %-e %B %Y")),
            "<second day>".to_owned(),
        ),
        (format!("\"{}\"", local(0, "%R")), "<time>".to_owned()),
    ] {
        assert!(tree.contains(&local), "{local} is not in the tree:\n{tree}");
        tree = tree.replace(&local, &written);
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
    // back whole, which has no folder of the dataset's to go to.
    act(&window, "win.folder-versions", None);
    let shown = versions_dialog(&window);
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

/// The versions of a file listed by day, newest first, each by the time it
/// was kept with its size and modification; the tree named whole, each
/// row's buttons without an access key -- GTK cycles between widgets that
/// share one instead of pressing one -- and named for assistive technology,
/// the newest row focused so that Tab leads into its buttons.
/// Restored, the version is beside the file under a name of its own;
/// replaced, the file now is in the trash and the version at its place,
/// undone in two steps: the copy first, asked as a copy's undo is, then the
/// trashing, which brings the file now back.
fn listed() {
    let dataset = Dataset::laid_out();
    let window = dataset.window("");
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    let modified = atomos_files::format::date(
        super::changed()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| i64::try_from(since.as_secs()).unwrap_or(0)),
    );
    assert_eq!(
        rows(&shown),
        [
            (local(1, "%R"), format!("21 bytes \u{b7} {modified}")),
            (local(0, "%R"), format!("12 bytes \u{b7} {modified}")),
        ]
    );
    accessibility::compare(&tree_of(&shown, &dataset), &golden("versions", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(accessibility::unnamed(&shown), Vec::<String>::new());
    assert_eq!(
        buttons_offered(&shown),
        [["Restore", "Replace"], ["Restore", "Replace"]]
    );
    // The newest version has the focus, Tab leading into its buttons.
    assert_eq!(
        gtk::prelude::RootExt::focus(&window),
        action_rows(&shown)
            .first()
            .map(|row| row.clone().upcast::<gtk::Widget>())
    );
    for row in action_rows(&shown) {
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
    pressed(&shown, 0, "Restore");
    let restored = dataset.at("report (2).txt");
    until("the version restored beside the file", || {
        std::fs::read_to_string(&restored).is_ok_and(|text| text == "second draft, longer\n")
    });
    assert_eq!(
        std::fs::read_to_string(dataset.at("report.txt")).unwrap_or_default(),
        "now\n"
    );
    until("the dialog closes", || window.visible_dialog().is_none());
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    pressed(&shown, 1, "Replace");
    until("the version put in the file's place", || {
        std::fs::read_to_string(dataset.at("report.txt")).is_ok_and(|text| text == "first draft\n")
    });
    ended();
    let trash = Trash::home(&glib::user_data_dir());
    let trashed = || {
        trash
            .list(usize::MAX)
            .unwrap_or_else(|error| panic!("{}", error.text()))
            .entries
            .into_iter()
            .find(|entry| entry.original == Some(dataset.at("report.txt")))
    };
    let in_trash = trashed().unwrap_or_else(|| panic!("the file now is not in the trash"));
    assert_eq!(
        std::fs::read_to_string(&in_trash.file).unwrap_or_default(),
        "now\n"
    );
    act(&window, "win.undo", None);
    answered(&window, "agreed");
    ended();
    until("the undo ends", || !window.history().busy());
    assert!(!dataset.at("report.txt").exists(), "the copy undone first");
    assert!(trashed().is_some(), "the file now still in the trash");
    undone(&window);
    assert_eq!(
        std::fs::read_to_string(dataset.at("report.txt")).unwrap_or_default(),
        "now\n"
    );
    assert!(trashed().is_none());
    window.destroy();
}

/// Replace is offered only where it can put the file now in the home trash
/// and a file in its place: not where the file now lies on another file
/// system than the trash -- a folder of the person's that is a dataset of
/// its own -- nor for a version that was a folder where the file now is a
/// file, nor for a file's version where a folder is now; Restore is offered
/// in each.
fn replace_offered() {
    let elsewhere = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let device = |path: &Path| {
        std::os::unix::fs::MetadataExt::dev(
            &std::fs::metadata(path).unwrap_or_else(|error| panic!("{}", said(&error))),
        )
    };
    assert_ne!(
        device(elsewhere),
        device(&glib::home_dir()),
        "the test's directory and the harness's home, in the system's temporary directory, \
         are two file systems, as they are on the build machines (§5d rule 31)"
    );
    let dataset = Dataset::laid_out_in(elsewhere);
    let window = dataset.window("");
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    assert_eq!(
        buttons_offered(&versions_dialog(&window)),
        [["Restore"], ["Restore"]]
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
    assert_eq!(buttons_offered(&shown), [["Restore"]]);
    dismissed(&window);
    // And a file's version where the place is a folder now: the folder is
    // not put in the trash for a file.
    std::fs::write(kept_in(&dataset, 0, "turned"), "a file then\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::create_dir(dataset.at("turned")).unwrap_or_else(|error| panic!("{}", said(&error)));
    atomos_files::versions_dialog::show(&window, dataset.at("turned"));
    let shown = versions_dialog(&window);
    assert_eq!(rows(&shown).len(), 1);
    assert_eq!(buttons_offered(&shown), [["Restore"]]);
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
    let window = dataset.window("");
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    let tree = tree_of(&shown, &dataset);
    let unnamed = accessibility::unnamed(&shown);
    dismissed(&window);
    window.destroy();
    application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    accessibility::compare(&tree, &golden("versions-german", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(unnamed, Vec::<String>::new());
}

/// A file new since the last snapshot has none: the page says so, and
/// since when versions are kept.
fn none() {
    let dataset = Dataset::laid_out();
    dataset.save("new.txt", "new\n");
    let window = dataset.window("");
    select(&window, &["new.txt"]);
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    let pages: adw::ViewStack = part(&shown, "pages");
    assert_eq!(pages.visible_child_name().as_deref(), Some("none"));
    let page: EmptyState = part(&shown, "none_page");
    assert_eq!(
        (page.kind(), page.title(), page.description()),
        (
            Kind::Empty,
            String::from("No Earlier Versions"),
            format!(
                "Earlier versions are kept from {}.",
                local(0, "%A, %-e %B %Y, %R")
            )
        )
    );
    dismissed(&window);
    window.destroy();
}

/// Versions that cannot be read -- the mount table gone once the file was
/// selected and Earlier Versions offered -- are shown as the kit's failed
/// state, in the app's words (R23.6). Technique: error guessing. Oracle:
/// the message the port gives a read that fails, `VERSIONS_UNREAD`.
fn unread() {
    let dataset = Dataset::laid_out();
    let window = dataset.window("");
    select(&window, &["report.txt"]);
    std::fs::remove_file(dataset.table()).unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    let pages: adw::ViewStack = part(&shown, "pages");
    assert_eq!(pages.visible_child_name().as_deref(), Some("none"));
    let page: EmptyState = part(&shown, "none_page");
    assert_eq!(
        (page.kind(), page.title(), page.description()),
        (
            Kind::Failed,
            String::from("No Earlier Versions"),
            String::from("The earlier versions could not be read.")
        )
    );
    dismissed(&window);
    window.destroy();
}

/// The folder's own versions, the older holding a file deleted since; the
/// older opened, the window browses it read-only under a banner that says
/// when it was kept; the deleted file restored to the folder as it is now,
/// and the banner's button shows that folder.
fn browsed() {
    let dataset = Dataset::laid_out();
    let window = dataset.window("Documents");
    act(&window, "win.folder-versions", None);
    let shown = versions_dialog(&window);
    // A folder's version is restored, never put in the folder's place.
    assert_eq!(buttons_offered(&shown), [["Restore"], ["Restore"]]);
    let older = action_rows(&shown)
        .into_iter()
        .nth(1)
        .unwrap_or_else(|| panic!("no older row"));
    assert!(
        older
            .subtitle()
            .is_some_and(|said| said.starts_with("2 items"))
    );
    older.emit_activate();
    until("the version browsed", || {
        window
            .browser()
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
            local(0, "%A, %-e %B %Y, %R")
        )
    );
    select(&window, &["gone.txt"]);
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
    act(&window, "win.restore-version", None);
    until("the deleted file copied back", || {
        std::fs::read_to_string(dataset.at("Documents/gone.txt"))
            .is_ok_and(|text| text == "deleted since\n")
    });
    act(&window, "win.current-folder", None);
    loaded(&window);
    assert_eq!(window.browser().folder(), Some(dataset.at("Documents")));
    assert!(!banner.is_revealed());
    assert!(enabled(&window, "win.new-folder"));
    assert!(enabled(&window, "win.paste"));
    // The directory of snapshots itself: no version, and read-only too --
    // a folder made or renamed there would be a snapshot made or renamed.
    window.browser().go(Location::Folder(dataset.at(SNAPSHOTS)));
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
/// offer Restore alone: there is nothing to put in the trash.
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
    assert_eq!(buttons_offered(&shown), [["Restore"]]);
    dismissed(&window);
    window.destroy();
}

/// A replace that cannot put the file now in the trash changes nothing; one
/// whose copy stops -- the snapshot thinned while the dialog showed its
/// version -- leaves the file now in the trash, whence it is restored; and
/// one whose window closes runs to its end without it.
fn replace_stopped() {
    let dataset = Dataset::laid_out();
    let trash = Trash::home(&glib::user_data_dir());
    for folder in [trash.info(), trash.files()] {
        std::fs::create_dir_all(folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let mode = |path: &Path, bits: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    let window = dataset.window("");
    let now = || std::fs::read_to_string(dataset.at("report.txt")).ok();
    mode(&trash.info(), 0o500);
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    pressed(&versions_dialog(&window), 1, "Replace");
    ended();
    mode(&trash.info(), 0o755);
    assert_eq!(now().as_deref(), Some("now\n"));
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    let shown = versions_dialog(&window);
    std::fs::remove_file(kept_in(&dataset, 0, "report.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    pressed(&shown, 1, "Replace");
    ended();
    assert_eq!(now(), None);
    let entry = trash
        .list(usize::MAX)
        .unwrap_or_else(|error| panic!("{}", error.text()))
        .entries
        .into_iter()
        .find(|entry| entry.original == Some(dataset.at("report.txt")))
        .unwrap_or_else(|| panic!("the file now is not in the trash"));
    assert_eq!(
        std::fs::read_to_string(&entry.file).unwrap_or_default(),
        "now\n"
    );
    trash
        .delete(&entry)
        .unwrap_or_else(|error| panic!("{}", error.text()));
    window.destroy();
    dataset.save("report.txt", "again\n");
    let window = dataset.window("");
    select(&window, &["report.txt"]);
    act(&window, "win.versions", None);
    pressed(&versions_dialog(&window), 0, "Replace");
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
    assert_eq!(window.browser().folder(), Some(dataset.root()));
    went(&window, Location::Recent);
    window.action_set_enabled("win.folder-versions", true);
    act(&window, "win.folder-versions", None);
    assert!(window.visible_dialog().is_none());
    window.destroy();
}
