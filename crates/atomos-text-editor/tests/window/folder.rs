// SPDX-License-Identifier: GPL-3.0-or-later

//! The folder pane (roadmap M12.22): a folder opened in a window shows as a
//! tree beside the text, folders first and names in the order a person
//! reads numbers; hidden entries and those the folder's `.gitignore` files
//! ignore are left out until the pane's menu shows them, and the menu's
//! choice is the person's for every window; the tree follows the folder as
//! files and rules change; a file activated opens in the window, a FIFO
//! does not; the pane is toggled by its key and leaves with its folder;
//! and the folder, or a row's, opens in the app that opens folders.
//!
//! The oracles are gitignore(5) for what is ignored (each case's rule named
//! beside it), GLib's file name collation for the order, and the folder
//! the app that opens folders is asked to open, by D-Bus activation.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::program;
use atomos_desktop_kit::utility_pane::Presentation;
use atomos_desktop_testkit::activation::App;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::wait::until_telling;
use atomos_desktop_testkit::{layout, picture, translations};
use atomos_journal::Priority;
use atomos_journal::message::text_editor::TEXT_EDITOR_FOLDER_NOT_SHOWN;
use atomos_layout::MINIMUM_SIZE;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_text_editor::application;
use atomos_text_editor::folder_pane::FolderPane;
use atomos_text_editor::messages::{self, translated};
use atomos_text_editor::settings::keys;
use atomos_text_editor::window::Window;
use gtk::gdk::{Key, ModifierType};

use super::{
    activate, descendants, drained, fresh_settings, golden, page, said, scratch, until, window,
};

/// The tests of this part.
pub(super) fn folder_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_folder_shows_folders_first_and_hides_what_is_ignored_or_hidden",
            tree_shown,
        ),
        Test::new(
            "a_folder_s_names_are_in_the_desktop_s_one_order_of_names",
            tree_ordered,
        ),
        Test::new(
            "the_pane_s_toggles_show_ignored_and_hidden_entries_for_every_window",
            toggles,
        ),
        Test::new(
            "a_nearer_gitignore_re_includes_and_an_excluded_folder_stays_excluded",
            nested_rules,
        ),
        Test::new("symbolic_links_are_weighed_and_read_as_git_does", linked),
        Test::new("the_tree_follows_files_and_rules_as_they_change", followed),
        Test::new(
            "a_large_folder_shows_every_entry_its_rules_leave_while_rules_and_files_change",
            large_folder,
        ),
        Test::new(
            "a_gitignore_past_the_bound_of_the_rules_in_force_is_not_taken",
            rules_in_force_bounded,
        ),
        Test::new(
            "a_file_that_becomes_a_folder_the_rules_ignore_leaves_the_tree",
            file_became_folder,
        ),
        Test::new(
            "a_folder_listed_while_its_rules_are_made_shows_its_entries_once_weighed",
            slow_rules,
        ),
        Test::new(
            "names_and_rules_beyond_utf_8_are_weighed_by_their_bytes",
            foreign_bytes,
        ),
        Test::new(
            "a_file_activated_opens_in_the_window_and_a_fifo_does_not",
            activated,
        ),
        Test::new(
            "the_pane_is_toggled_by_its_key_and_leaves_with_its_folder",
            toggled,
        ),
        Test::new(
            "a_narrow_window_s_folder_pane_fits_and_closes_once_a_file_opens",
            narrow_folder,
        ),
        Test::new(
            "at_half_a_screen_the_folder_leaves_the_properties_room_over_the_text",
            half_screen,
        ),
        Test::new(
            "the_panes_are_drawn_beside_and_as_sheets_dark_and_in_german",
            pane_pictures,
        ),
        Test::new("a_folder_that_cannot_be_read_says_why", unreadable_folder),
        Test::new(
            "a_folder_without_a_path_is_listed_by_its_address",
            without_path,
        ),
        Test::new("the_folder_opens_in_files_or_says_it_cannot", in_files),
        Test::new(
            "a_row_s_menu_opens_by_a_secondary_click_or_a_long_press_and_opens_its_row",
            row_menu_opened,
        ),
        Test::new(
            "the_menu_key_and_shift_f10_open_the_selected_row_s_menu_and_other_keys_pass",
            row_menu_by_key,
        ),
        Test::new(
            "a_row_s_menu_shows_its_file_or_its_folder_in_files",
            row_in_files,
        ),
        Test::new(
            "open_folder_asks_for_a_folder_beginning_in_the_one_shown",
            chosen_folder,
        ),
    ]
}

/// The window's folder pane.
fn pane_of(window: &Window) -> FolderPane {
    window.folder_pane()
}

/// The rows the tree shows, each its name indented two spaces a level.
fn rows(pane: &FolderPane) -> Vec<String> {
    let Some(model) = pane.list_view().model() else {
        return Vec::new();
    };
    (0..model.n_items())
        .filter_map(|position| model.item(position).and_downcast::<gtk::TreeListRow>())
        .filter_map(|row| {
            let info = row.item().and_downcast::<gio::FileInfo>()?;
            let depth = usize::try_from(row.depth()).unwrap_or(0);
            Some(format!("{}{}", "  ".repeat(depth), info.display_name()))
        })
        .collect()
}

/// The name the pane's bar gives its folder.
fn heading(pane: &FolderPane) -> String {
    descendants(pane.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .find(|label| label.has_css_class("heading"))
        .unwrap_or_else(|| panic!("the pane names no folder"))
        .label()
        .to_string()
}

/// Waits until the tree shows `expected`, within the liveness bound, and
/// says what it showed where it did not.
#[track_caller]
fn until_rows(pane: &FolderPane, what: &str, expected: &[&str]) {
    until_telling(
        what,
        || rows(pane) == expected,
        || format!("the tree shows {:?}", rows(pane)),
    );
}

/// The position of the row named `name`, indentation included.
fn position_of(pane: &FolderPane, name: &str) -> u32 {
    let found = rows(pane)
        .iter()
        .position(|row| row == name)
        .unwrap_or_else(|| panic!("no row {name} in {:?}", rows(pane)));
    u32::try_from(found).unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// Activates the row named `name` as a click or Enter does.
fn activate_row(pane: &FolderPane, name: &str) {
    let position = position_of(pane, name);
    pane.list_view()
        .emit_by_name::<()>("activate", &[&position]);
    drained();
}

/// Writes `contents` to `name` under `root`, its directories made first.
fn place(root: &Path, name: &str, contents: &str) {
    let path = root.join(name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    std::fs::write(&path, contents).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// A folder of every kind of entry: folders and files whose names hold
/// numbers, a hidden file, and what its `.gitignore` ignores.
fn project(root: &Path) {
    place(root, "b.txt", "b\n");
    place(root, "a10.txt", "a10\n");
    place(root, "a2.txt", "a2\n");
    place(root, "src/main.rs", "fn main() {}\n");
    place(root, "build/out.o", "object\n");
    place(root, "debug.log", "log\n");
    place(root, ".hidden", "hidden\n");
    // gitignore(5): "*.log" matches at any level; "build/" only a
    // directory.
    place(root, ".gitignore", "*.log\nbuild/\n");
}

/// The window with `root` opened in its pane, the settings fresh.
fn folder_opened(root: &Path) -> (Window, FolderPane) {
    fresh_settings();
    let window = window();
    window.open_folder(&gio::File::for_path(root));
    drained();
    let pane = pane_of(&window);
    (window, pane)
}

/// A folder's tree: folders first, names in the desktop's one order of
/// names (`a2` before `a10`), with the hidden file, the ignored log and the
/// ignored build folder left out (requirement M12.22: "ignored and hidden
/// files hidden"; technique: partition of entries by kind; oracle:
/// gitignore(5) and decision 0205's order of names).
fn tree_shown() {
    let root = scratch();
    project(root.path());
    let (window, pane) = folder_opened(root.path());
    until_rows(
        &pane,
        "the tree read",
        &["src", "a2.txt", "a10.txt", "b.txt"],
    );
    assert!(
        window.folder_utility_pane().open(),
        "a folder opened shows the pane"
    );
    let expected = root
        .path()
        .file_name()
        .map(|name| name.to_string_lossy().into_owned());
    assert_eq!(Some(heading(&pane)), expected);
    window.destroy();
}

/// Verifies: R23.4. Technique: partition, names apart by case, accent and
/// number. Oracle: specification (decision 0205 item 5: folders first,
/// then the lower case first, an accent beside its letter, numbers by
/// their value; GLib's file name collation in the C locale would put
/// `B.txt` before `a.txt` and `\u{C9}.txt` last).
fn tree_ordered() {
    let root = scratch();
    for name in [
        "b.txt",
        "B.txt",
        "a.txt",
        "\u{C9}.txt",
        "e.txt",
        "file10",
        "file2",
    ] {
        place(root.path(), name, "text\n");
    }
    place(root.path(), "Zed/inside.txt", "text\n");
    let (window, pane) = folder_opened(root.path());
    until_rows(
        &pane,
        "the tree read in the one order of names",
        &[
            "Zed",
            "a.txt",
            "b.txt",
            "B.txt",
            "e.txt",
            "\u{C9}.txt",
            "file2",
            "file10",
        ],
    );
    window.destroy();
}

/// Each toggle of the pane's menu shows what it names and nothing else,
/// and is kept in the settings, so that the next window's pane shows the
/// same (requirement: "two toggles ... remembered per app"; technique:
/// state transition over the two toggles; oracle: the specification's
/// partition of entries).
fn toggles() {
    let root = scratch();
    project(root.path());
    let (window, pane) = folder_opened(root.path());
    until_rows(
        &pane,
        "the tree read",
        &["src", "a2.txt", "a10.txt", "b.txt"],
    );
    activate(&pane, "folder.show-ignored");
    until_rows(
        &pane,
        "the ignored entries shown",
        &["build", "src", "a2.txt", "a10.txt", "b.txt", "debug.log"],
    );
    activate(&pane, "folder.show-hidden");
    until_rows(
        &pane,
        "the hidden entries shown",
        &[
            "build",
            "src",
            ".gitignore",
            ".hidden",
            "a2.txt",
            "a10.txt",
            "b.txt",
            "debug.log",
        ],
    );
    let settings = fresh_settings_kept();
    assert!(settings.boolean(keys::FOLDER_SHOW_HIDDEN));
    assert!(settings.boolean(keys::FOLDER_SHOW_IGNORED));
    activate(&pane, "folder.show-ignored");
    until_rows(
        &pane,
        "the ignored entries hidden again",
        &["src", ".gitignore", ".hidden", "a2.txt", "a10.txt", "b.txt"],
    );
    window.destroy();
    fresh_settings();
}

/// The settings as they are, not reset.
fn fresh_settings_kept() -> gio::Settings {
    gio::Settings::new(atomos_text_editor::settings::SCHEMA.word())
}

/// A nearer `.gitignore` takes back what a farther one ignored, and a
/// folder the farther one excludes keeps everything in it ignored
/// (requirement: "every .gitignore from the opened folder down; negation;
/// the nearer file wins"; technique: boundary between two levels of rules;
/// oracle: gitignore(5): "patterns in lower level files ... override those
/// in higher level files" and "It is not possible to re-include a file if
/// a parent directory of that file is excluded").
fn nested_rules() {
    let root = scratch();
    place(root.path(), ".gitignore", "*.log\nvendor/\n");
    place(root.path(), "logs/.gitignore", "!keep.log\n");
    place(root.path(), "logs/keep.log", "kept\n");
    place(root.path(), "logs/drop.log", "dropped\n");
    place(root.path(), "vendor/.gitignore", "!*\n");
    place(root.path(), "vendor/lib.rs", "\n");
    let (window, pane) = folder_opened(root.path());
    until_rows(&pane, "the tree read", &["logs"]);
    activate_row(&pane, "logs");
    until_rows(&pane, "the nearer rule applied", &["logs", "  keep.log"]);
    activate(&pane, "folder.show-ignored");
    until_rows(
        &pane,
        "everything shown",
        &["logs", "  drop.log", "  keep.log", "vendor"],
    );
    activate_row(&pane, "vendor");
    until_rows(
        &pane,
        "the excluded folder's entries shown while ignored ones are",
        &["logs", "  drop.log", "  keep.log", "vendor", "  lib.rs"],
    );
    activate(&pane, "folder.show-ignored");
    until_rows(
        &pane,
        "the excluded folder hidden whatever its own rules say",
        &["logs", "  keep.log"],
    );
    window.destroy();
    fresh_settings();
}

/// A symbolic link to a folder is weighed as no folder, so that a pattern
/// for folders alone leaves it shown, and a `.gitignore` that is a link is
/// not read (requirement: "our own gitignore(5) matcher" with Git's
/// semantics; technique: equivalence classes of an entry's kind and of a
/// rules file's kind; oracle: gitignore(5): a trailing slash matches "only
/// directories" -- a link is none to Git -- and "Git does not follow
/// symbolic links when accessing a .gitignore file in the working tree").
fn linked() {
    let root = scratch();
    place(
        root.path(),
        ".gitignore",
        "build/
out/
",
    );
    place(
        root.path(),
        "out/object.o",
        "object
",
    );
    place(
        root.path(),
        "sub/notes.txt",
        "notes
",
    );
    place(
        root.path(),
        "rules",
        "*.txt
",
    );
    let link = |target: &str, at: &str| {
        std::os::unix::fs::symlink(target, root.path().join(at))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    link("out", "build");
    link("../rules", "sub/.gitignore");
    let (window, pane) = folder_opened(root.path());
    until_rows(&pane, "the tree read", &["build", "sub", "rules"]);
    activate_row(&pane, "sub");
    until_rows(
        &pane,
        "the linked rules not read",
        &["build", "sub", "  notes.txt", "rules"],
    );
    window.destroy();
}

/// A folder of many entries, listed in GIO's batches, shows every entry its
/// rules leave once listed, and keeps showing every one when its rules
/// change while entries are made: an entry listed while every entry is
/// weighed again is weighed against the new rules once that ends, never
/// lost to it (requirement: "a lazy `GtkTreeListModel` with a file
/// monitor", review finding 1 of 2026-12-22; technique: state transition
/// -- the rules read in the middle of a listing of several batches, and
/// rewritten while files are made -- with rules made slow to weigh, a
/// thousand wildcard patterns that match nothing, so that the files are
/// made while the whole weighing runs; oracle: gitignore(5) applied to the
/// folder as it is, every `.txt` shown and every `.log` hidden).
fn large_folder() {
    let root = scratch();
    let names = |prefix: &str, count: usize| -> Vec<String> {
        (0..count)
            .map(|index| format!("{prefix}{index:04}"))
            .collect()
    };
    let slow = "*q*z*\n".repeat(1000);
    for name in names("f", 500) {
        place(root.path(), &format!("{name}.txt"), "");
        place(root.path(), &format!("{name}.log"), "");
    }
    place(root.path(), ".gitignore", &format!("{slow}*.log\n"));
    let (window, pane) = folder_opened(root.path());
    let shown = |prefixes: &[(&str, usize)]| -> Vec<String> {
        prefixes
            .iter()
            .flat_map(|(prefix, count)| names(prefix, *count))
            .map(|name| format!("{name}.txt"))
            .collect()
    };
    let expected = shown(&[("f", 500)]);
    let expected: Vec<&str> = expected.iter().map(String::as_str).collect();
    until_rows(&pane, "every entry the rules leave", &expected);
    // The rules rewritten, and files made at once: their listing and the
    // weighing of every entry again run side by side.
    place(
        root.path(),
        ".gitignore",
        &format!("# rewritten\n{slow}*.log\n"),
    );
    for name in names("g", 200) {
        place(root.path(), &format!("{name}.txt"), "");
        place(root.path(), &format!("{name}.log"), "");
    }
    let expected = shown(&[("f", 500), ("g", 200)]);
    let expected: Vec<&str> = expected.iter().map(String::as_str).collect();
    until_rows(&pane, "every entry made shown beside the rest", &expected);
    window.destroy();
}

/// A file the rules leave shown that becomes a folder they ignore goes
/// from the tree (requirement: ignoring follows gitignore(5) as the folder
/// changes, M12.22; technique: state transition of one entry's kind, a
/// file replaced by a folder of its name; oracle: gitignore(5): a trailing
/// slash matches "only directories").
fn file_became_folder() {
    let root = scratch();
    place(root.path(), ".gitignore", "build/\n");
    place(root.path(), "build", "");
    place(root.path(), "keep.txt", "");
    let (window, pane) = folder_opened(root.path());
    until_rows(
        &pane,
        "a file of the folder's name shown",
        &["build", "keep.txt"],
    );
    std::fs::remove_file(root.path().join("build"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::create_dir(root.path().join("build"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_rows(&pane, "the folder of that name ignored", &["keep.txt"]);
    window.destroy();
}

/// A folder listed while the rules in force for it are still being made
/// shows its entries once they are weighed against them: making them asks
/// the rules above whether the folder itself is ignored, which a folder's
/// rules at the matcher's bounds make slow, on GIO's pool, while the
/// folder's listing ends long before (requirement: no matcher call holds
/// the window, and no entry listed meanwhile is lost, review of
/// 2026-12-22; technique: state transition with the rules made slow --
/// patterns of `*a` repeated against a folder's name of 255 bytes that
/// each almost matches; oracle: gitignore(5) applied to the folder: its
/// `.txt` shown and its `.log` ignored).
fn slow_rules() {
    let root = scratch();
    let pattern = "*a".repeat(127);
    let slow = format!("{pattern}\n").repeat(256);
    place(root.path(), ".gitignore", &format!("{slow}*.log\n"));
    let folder = format!("{}b", "a".repeat(254));
    place(root.path(), &format!("{folder}/x.txt"), "");
    place(root.path(), &format!("{folder}/y.log"), "");
    let (window, pane) = folder_opened(root.path());
    until_rows(&pane, "the folder weighed", &[folder.as_str()]);
    activate_row(&pane, &folder);
    let entry = "  x.txt".to_owned();
    until_rows(
        &pane,
        "the entry listed while its rules were made shown",
        &[folder.as_str(), entry.as_str()],
    );
    window.destroy();
}

/// A folder's `.gitignore` that would take the rules in force beyond their
/// bounds is not taken, and the rules above it stand there (requirement:
/// answering for an entry is bounded however deep a folder nests, review
/// finding 2 of 2026-12-22; technique: boundary value analysis, one
/// pattern past the bound of the rules in force; oracle: the matcher's
/// `MAXIMUM_PATTERNS` and gitignore(5) for the rules that stand).
fn rules_in_force_bounded() {
    let root = scratch();
    let half = "a\n".repeat(atomos_text_editor_model::gitignore::MAXIMUM_PATTERNS / 2);
    place(root.path(), ".gitignore", &format!("{half}top.txt\n"));
    place(root.path(), "sub/.gitignore", &format!("{half}below.txt\n"));
    place(root.path(), "top.txt", "");
    place(root.path(), "sub/below.txt", "");
    place(root.path(), "sub/top.txt", "");
    place(root.path(), "sub/kept.txt", "");
    let (window, pane) = folder_opened(root.path());
    until_rows(&pane, "the folder's rules applied", &["sub"]);
    activate_row(&pane, "sub");
    until_rows(
        &pane,
        "the file past the bound not taken, the rules above standing",
        &["sub", "  below.txt", "  kept.txt"],
    );
    window.destroy();
}

/// A `.gitignore` that is no UTF-8 is read, and names are weighed by their
/// bytes, as Git reads and weighs them (requirement: "our own gitignore(5)
/// matcher" with Git's semantics, review finding 5 of 2026-12-22;
/// technique: equivalence partitioning by encoding; oracle: gitignore(5):
/// `?` matches one byte of a name, here a Latin-1 one, and a comment's
/// bytes are passed over).
fn foreign_bytes() {
    use std::os::unix::ffi::OsStrExt as _;

    let root = scratch();
    std::fs::write(
        root.path().join(".gitignore"),
        b"# \xfcber\ncaf?.txt\n*.log\n",
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let named = |name: &[u8]| {
        std::fs::write(root.path().join(std::ffi::OsStr::from_bytes(name)), b"")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    named(b"caf\xe9.txt");
    named(b"caf\xc3\xa9.txt");
    named(b"debug.log");
    let (window, pane) = folder_opened(root.path());
    until_rows(
        &pane,
        "the Latin-1 name ignored, the UTF-8 one of two bytes kept",
        &["caf\u{e9}.txt"],
    );
    window.destroy();
}

/// A file made appears, one renamed shows by its new name, a rule written
/// hides what it names -- in the folder and in an open folder below it --
/// a change of the rules file's mode alone changes nothing, a rule removed
/// shows what it hid again, a file made, changed and removed at once
/// leaves the folder followed, and one removed goes (requirement: "a lazy
/// `GtkTreeListModel` with a file monitor"; technique: state transition
/// over the folder's changes; oracle: gitignore(5) applied to the folder
/// as it now is).
fn followed() {
    let root = scratch();
    place(root.path(), "a.txt", "a\n");
    place(root.path(), "sub/inner.txt", "inner\n");
    let (window, pane) = folder_opened(root.path());
    until_rows(&pane, "the tree read", &["sub", "a.txt"]);
    activate_row(&pane, "sub");
    until_rows(
        &pane,
        "the folder expanded",
        &["sub", "  inner.txt", "a.txt"],
    );
    place(root.path(), "b.txt", "b\n");
    until_rows(
        &pane,
        "a file made shown",
        &["sub", "  inner.txt", "a.txt", "b.txt"],
    );
    moved(
        Name::path(&root.path().join("a.txt")),
        Name::path(&root.path().join("d.txt")),
        Existing::Replaced,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_rows(
        &pane,
        "a file renamed shown by its new name",
        &["sub", "  inner.txt", "b.txt", "d.txt"],
    );
    moved(
        Name::path(&root.path().join("d.txt")),
        Name::path(&root.path().join("a.txt")),
        Existing::Replaced,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_rows(
        &pane,
        "a file renamed back",
        &["sub", "  inner.txt", "a.txt", "b.txt"],
    );
    place(root.path(), ".gitignore", "b.txt\ninner.txt\n");
    until_rows(&pane, "a rule written applied below too", &["sub", "a.txt"]);
    let rules = root.path().join(".gitignore");
    std::fs::set_permissions(&rules, std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(rows(&pane), ["sub", "a.txt"], "a mode changed the rules");
    std::fs::remove_file(&rules).unwrap_or_else(|error| panic!("{}", said(&error)));
    until_rows(
        &pane,
        "a rule removed taken back",
        &["sub", "  inner.txt", "a.txt", "b.txt"],
    );
    // A file made, changed and removed at once -- a build's temporary
    // file -- leaves the folder followed (GTK 4.18.6's own directory list
    // stopped here, which is why the pane lists directories itself).
    {
        let temporary = root.path().join("temporary");
        std::fs::write(&temporary, "1").unwrap_or_else(|error| panic!("{}", said(&error)));
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        std::fs::remove_file(&temporary).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    place(root.path(), "c.txt", "c\n");
    until_rows(
        &pane,
        "a file made after a temporary one shown",
        &["sub", "  inner.txt", "a.txt", "b.txt", "c.txt"],
    );
    std::fs::remove_file(root.path().join("c.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_rows(
        &pane,
        "a file removed gone",
        &["sub", "  inner.txt", "a.txt", "b.txt"],
    );
    window.destroy();
}

/// A folder without a path -- here the program's own resources -- is
/// listed as any other, named by its address, with no rules of its own
/// (requirement: the pane shows any folder GIO lists; technique: boundary
/// of GIO's file kinds; oracle: the resource bundle's own directories).
fn without_path() {
    let folder = gio::File::for_uri("resource:///de/ts13/atomos/TextEditor");
    fresh_settings();
    let window = window();
    window.open_folder(&folder);
    let pane = pane_of(&window);
    until("the resource listed", || !rows(&pane).is_empty());
    assert!(
        rows(&pane).iter().all(|row| !row.starts_with(' ')),
        "{:?}",
        rows(&pane)
    );
    assert_eq!(heading(&pane), folder.uri().to_string());
    window.destroy();
}

/// A regular file activated opens as a page of the window; a folder
/// activated expands and collapses; a FIFO activated opens nothing, as
/// reading one would wait for a writer for good (requirement: the pane
/// opens files in the window; technique: partition of entry types;
/// oracle: the window's pages).
fn activated() {
    let root = scratch();
    place(root.path(), "notes.txt", "notes\n");
    place(root.path(), "folder/inner.txt", "inner\n");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        root.path().join("pipe"),
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let (window, pane) = folder_opened(root.path());
    until_rows(&pane, "the tree read", &["folder", "notes.txt", "pipe"]);
    activate_row(&pane, "pipe");
    assert_eq!(window.pages().len(), 1, "a FIFO was opened");
    activate_row(&pane, "folder");
    until_rows(
        &pane,
        "the folder expanded",
        &["folder", "  inner.txt", "notes.txt", "pipe"],
    );
    activate_row(&pane, "folder");
    until_rows(
        &pane,
        "the folder collapsed",
        &["folder", "notes.txt", "pipe"],
    );
    activate_row(&pane, "notes.txt");
    until("the file opened", || {
        page(&window)
            .document()
            .file()
            .is_some_and(|file| file.equal(&gio::File::for_path(root.path().join("notes.txt"))))
    });
    for page in window.pages() {
        page.document().set_modified(false);
    }
    window.destroy();
}

/// The pane follows its toggle while there is a folder; without one the
/// toggle is off and its header button gone; the folder shown opened again,
/// or none closed again, changes nothing; closing the folder hides the
/// pane (requirement: "a start-side utility pane on F9"; technique: state
/// transition; oracle: the folder's utility pane's `open`, the toggle's
/// state, and the pane's `folder` told changed once a change).
fn toggled() {
    let window = window();
    assert!(
        !window.is_action_enabled("win.toggle-folder"),
        "the pane toggles without a folder"
    );
    let root = scratch();
    let changes = Rc::new(std::cell::Cell::new(0));
    let counted = Rc::clone(&changes);
    pane_of(&window).connect_folder_notify(move |_| counted.set(counted.get() + 1));
    window.open_folder(&gio::File::for_path(root.path()));
    window.open_folder(&gio::File::for_path(root.path()));
    drained();
    assert_eq!(changes.get(), 1, "the folder shown opened again");
    assert!(window.folder_utility_pane().open());
    activate(&window, "win.toggle-folder");
    assert!(
        !window.folder_utility_pane().open(),
        "the toggle hides the pane"
    );
    activate(&window, "win.toggle-folder");
    assert!(
        window.folder_utility_pane().open(),
        "the toggle shows the pane again"
    );
    activate(&pane_of(&window), "folder.close");
    pane_of(&window).set_folder(None::<&gio::File>);
    assert_eq!(pane_of(&window).folder(), None);
    assert_eq!(changes.get(), 2, "no folder closed again");
    assert!(
        !window.folder_utility_pane().open(),
        "the pane stays without its folder"
    );
    assert!(!window.is_action_enabled("win.toggle-folder"));
    window.destroy();
}

/// "Open Folder" asks for a folder in the file chooser, beginning in the
/// folder shown; closed, it changes nothing, and a folder chosen is shown
/// (requirement: "Open Folder (Shift+Ctrl+O)", M12.22; technique: state
/// transition through the chooser, closed and answered; oracle: the
/// chooser's own folder and the pane's).
#[expect(
    deprecated,
    reason = "GTK's own file chooser, which the file dialog shows where no portal is, is read only through its deprecated interface"
)]
fn chosen_folder() {
    let root = scratch();
    let [first, second] = ["first", "second"].map(|name| root.path().join(name));
    for folder in [&first, &second] {
        std::fs::create_dir(folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let (window, pane) = folder_opened(&first);
    activate(&window, "win.open-folder");
    let shown = super::shell::chooser(&window);
    let begun = shown
        .clone()
        .downcast::<gtk::FileChooserDialog>()
        .ok()
        .and_then(|chooser| chooser.current_folder());
    assert!(
        begun.is_some_and(|folder| folder.equal(&gio::File::for_path(&first))),
        "the chooser begins elsewhere"
    );
    shown.close();
    until("the chooser closing", || !shown.is_visible());
    assert!(
        pane.folder()
            .is_some_and(|folder| folder.equal(&gio::File::for_path(&first)))
    );
    activate(&window, "win.open-folder");
    let chooser = super::shell::chooser(&window)
        .downcast::<gtk::FileChooserDialog>()
        .unwrap_or_else(|_| panic!("not GTK's file chooser"));
    let chosen = gio::File::for_path(&second);
    chooser
        .set_current_folder(Some(&chosen))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the chooser in the folder", || {
        chooser
            .current_folder()
            .is_some_and(|folder| folder.equal(&chosen))
    });
    // A folder chooser answers its own folder where nothing in it is
    // selected.
    chooser.response(gtk::ResponseType::Accept);
    until("the chooser closing", || !chooser.is_visible());
    until("the chosen folder shown", || {
        pane.folder()
            .is_some_and(|folder| folder.equal(&gio::File::for_path(&second)))
    });
    window.destroy();
}

/// At the smallest size, 360 by 294, the folder pane is a bottom sheet over
/// the text with nothing warned of: hidden as the window narrows, shown by
/// its key, and closed once it has opened a file, the text then the
/// window's again (requirement: "a start-side utility pane", a bottom
/// sheet from the narrow width down, R23.7, M22.184; technique: boundary
/// at the smallest size, then state transition; oracle: the rulebook's
/// widths, the testkit's layout check and the pane's `open`).
fn narrow_folder() {
    let root = scratch();
    place(root.path(), "notes.txt", "notes\n");
    let (window, pane) = folder_opened(root.path());
    until_rows(&pane, "the tree read", &["notes.txt"]);
    assert_eq!(
        layout::fits(&window, MINIMUM_SIZE.width, MINIMUM_SIZE.height),
        Vec::<String>::new()
    );
    let utility = window.folder_utility_pane();
    assert_eq!(utility.presentation(), Presentation::Sheet);
    assert!(!utility.open(), "hidden as the window narrowed");
    activate(&window, "win.toggle-folder");
    assert!(utility.open(), "the key shows it over the text");
    activate_row(&pane, "notes.txt");
    until("the pane closed after the file opened", || !utility.open());
    for page in window.pages() {
        page.document().set_modified(false);
    }
    window.destroy();
}

/// A window with a folder named "project" of a file and a folder opened
/// in its pane, the tree read, and the folder's scratch directory, which
/// goes with it.
fn with_project() -> (Window, tempfile::TempDir) {
    let root = scratch();
    let folder = root.path().join("project");
    place(&folder, "notes.txt", "notes\n");
    place(&folder, "src/main.rs", "fn main() {}\n");
    let (window, pane) = folder_opened(&folder);
    until_rows(&pane, "the tree read", &["src", "notes.txt"]);
    (window, root)
}

/// `window` drawn, held to the golden `name` of `topic`.
fn held_to_golden(window: &Window, topic: &str, name: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, name))
        .unwrap_or_else(|error| panic!("{topic} {name}: {}", said(&error)));
}

/// Verifies: R23.7 for the folder and the properties at half a 1920-pixel
/// screen, as M12.22's amendment of 2026-12-24 records them (the
/// coordinator: text and two panes are three columns, and below that
/// width the folder pushes the properties over the text). Technique:
/// equivalence partitioning, one width between the two-column width and
/// the room of three columns. Oracle: the folder beside the text at the
/// pane's narrowest, 280 pixels; the text keeping the other 680; the
/// properties over its end at the pane's widest, 360, as libadwaita
/// gives a pane over the content; and the golden picture of the window.
fn half_screen() {
    let (window, _root) = with_project();
    assert_eq!(layout::fits(&window, 960, 700), Vec::<String>::new());
    activate(&window, "win.toggle-properties");
    let folder = window.folder_utility_pane();
    let properties = window.properties_utility_pane();
    assert_eq!(folder.presentation(), Presentation::Beside);
    assert_eq!(properties.presentation(), Presentation::Overlay);
    assert!(folder.open() && properties.open(), "both shown");
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let folder_width = folder.split_view().sidebar().map_or(0, |pane| pane.width());
    assert_eq!(folder_width, 280, "the folder at the pane's narrowest");
    assert_eq!(properties.width(), 680, "the text keeps the rest");
    let properties_width = properties
        .split_view()
        .sidebar()
        .map_or(0, |pane| pane.width());
    assert_eq!(properties_width, 360, "the properties over the text");
    held_to_golden(&window, "half-screen", "window.png");
    window.destroy();
}

/// Sets the look `look` up -- the dark style or the German translation --
/// and gives what sets it back.
fn looked(look: &str) -> Box<dyn FnOnce()> {
    if look == "dark" {
        let styles = adw::StyleManager::default();
        styles.set_color_scheme(adw::ColorScheme::ForceDark);
        until("the dark style", || styles.is_dark());
        Box::new(move || {
            styles.set_color_scheme(adw::ColorScheme::Default);
            drained();
        })
    } else {
        let compiled = translations::compiled(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
            messages::DOMAIN,
            Path::new(env!("CARGO_TARGET_TMPDIR")),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        application::PROGRAM.translate_from(compiled.path());
        Box::new(move || {
            application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
            drop(compiled);
        })
    }
}

/// Verifies: the brief of M22.184 ("goldens of both apps in light, dark
/// and high contrast, German"; high contrast dropped by the owner's
/// D-20261226-1638) for the folder and the properties, beside the text and
/// as bottom sheets. Technique: equivalence partitioning
/// over the looks and the two presentations, one sheet at a time.
/// Oracle: the golden pictures of each, and the panes' state: both
/// beside at 1400 pixels, one sheet over the text at 500.
fn pane_pictures() {
    for look in ["dark", "german"] {
        let restore = looked(look);
        let topic = format!("panes-{look}");
        let (window, _root) = with_project();
        assert_eq!(layout::fits(&window, 1400, 700), Vec::<String>::new());
        activate(&window, "win.toggle-properties");
        let folder = window.folder_utility_pane();
        let properties = window.properties_utility_pane();
        assert!(folder.open() && properties.open(), "{look}: both beside");
        assert_eq!(properties.presentation(), Presentation::Beside, "{look}");
        held_to_golden(&window, &topic, "beside.png");
        assert_eq!(layout::fits(&window, 500, 700), Vec::<String>::new());
        assert_eq!(folder.presentation(), Presentation::Sheet, "{look}");
        activate(&window, "win.toggle-folder");
        assert!(folder.open() && !properties.open(), "{look}: the folder");
        held_to_golden(&window, &topic, "folder-sheet.png");
        activate(&window, "win.toggle-properties");
        assert!(
            properties.open() && !folder.open(),
            "{look}: the properties"
        );
        held_to_golden(&window, &topic, "properties-sheet.png");
        window.destroy();
        restore();
    }
}

/// A folder that cannot be listed shows why in the pane, in GIO's words
/// (requirement: a failure is said, R13; technique: error guessing;
/// oracle: the error GIO gives for a missing directory).
fn unreadable_folder() {
    let root = scratch();
    let missing = root.path().join("missing");
    let (window, pane) = folder_opened(&missing);
    until("the failure said", || {
        descendants(pane.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<adw::StatusPage>().ok())
            .any(|status| status.is_mapped() && status.description().is_some())
    });
    window.destroy();
}

/// The app the tests install to open folders, reached by D-Bus
/// activation, as Files is.
const FOLDERS: &str = "de.ts13.atomos.test.Folders";

/// Installs the app [`FOLDERS`] as the default for folders, and waits until
/// GIO knows it.
fn folders_app_installed() {
    let data = glib::user_data_dir().join("applications");
    std::fs::create_dir_all(&data).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(
        data.join(format!("{FOLDERS}.desktop")),
        format!(
            "[Desktop Entry]\nType=Application\nName={FOLDERS}\nDBusActivatable=true\n\
             MimeType=inode/directory;\n"
        ),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let config = glib::user_config_dir();
    std::fs::create_dir_all(&config).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(
        config.join("mimeapps.list"),
        format!("[Default Applications]\ninode/directory={FOLDERS}.desktop\n"),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("GIO knows the app that opens folders", || {
        folders_app().is_some_and(|id| id == format!("{FOLDERS}.desktop"))
    });
}

/// Removes the app [`folders_app_installed`] installed, and waits until GIO
/// forgets it.
fn folders_app_removed() {
    std::fs::remove_file(
        glib::user_data_dir()
            .join("applications")
            .join(format!("{FOLDERS}.desktop")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::remove_file(glib::user_config_dir().join("mimeapps.list"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("GIO forgets the app that opens folders", || {
        folders_app().is_none()
    });
}

/// The desktop identifier of the app that opens folders.
fn folders_app() -> Option<String> {
    gio::AppInfo::default_for_type("inode/directory", false)
        .and_then(|app| app.id())
        .map(String::from)
}

/// The addresses the app that opens folders was asked to open, once it
/// was asked `count` times, in order.
fn folders_opened(app: &App, count: usize) -> Vec<Vec<String>> {
    until("the app that opens folders asked", || {
        app.opened().len() >= count
    });
    app.opened().into_iter().map(|(uris, _)| uris).collect()
}

/// "Open in Files" opens the folder with the app that opens folders --
/// Files on the desktop -- through GTK's file launcher; with no such app a
/// toast says it could not, and the journal why (requirement: "Open in
/// Files is in the pane's menu"; technique: partition by the app's
/// presence; oracle: the folder the app is asked to open, by D-Bus
/// activation's `Open`, and the program's message).
fn in_files() {
    let root = scratch();
    let (window, pane) = folder_opened(root.path());
    activate(&pane, "folder.open-in-files");
    let toast = translated(messages::FOLDER_NOT_SHOWN);
    until("a toast saying Files was not reached", || {
        descendants(window.upcast_ref())
            .into_iter()
            .filter(|widget| widget.ancestor(adw::ToastOverlay::static_type()).is_some())
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .any(|label| label.label() == toast)
    });
    let unshown = journal::awaited(Sought::Message(&TEXT_EDITOR_FOLDER_NOT_SHOWN));
    assert_eq!(unshown.priority, Priority::Warning);
    folders_app_installed();
    let folders = App::served(FOLDERS).unwrap_or_else(|error| panic!("{}", said(&error)));
    activate(&pane, "folder.open-in-files");
    let folder = gio::File::for_path(root.path()).uri().to_string();
    assert_eq!(folders_opened(&folders, 1), [vec![folder]]);
    window.destroy();
    drop(folders);
    folders_app_removed();
}

/// The widget of the row named `name` -- its expander --, once the list
/// has made it.
fn row_expander(pane: &FolderPane, name: &str) -> gtk::TreeExpander {
    let found = || {
        descendants(pane.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::TreeExpander>().ok())
            .find(|expander| {
                expander
                    .list_row()
                    .and_then(|row| row.item())
                    .and_downcast::<gio::FileInfo>()
                    .is_some_and(|info| info.display_name().as_str() == name)
            })
    };
    until(&format!("the row {name} made"), || found().is_some());
    found().unwrap_or_else(|| panic!("no row {name}"))
}

/// Emits a secondary click's press on the row named `name`, through the
/// click its widget holds for it.
fn row_secondary_click(pane: &FolderPane, name: &str) {
    row_expander(pane, name)
        .observe_controllers()
        .into_iter()
        .filter_map(Result::ok)
        .filter_map(|controller| controller.downcast::<gtk::GestureClick>().ok())
        .find(|click| click.button() == gtk::gdk::BUTTON_SECONDARY)
        .unwrap_or_else(|| panic!("no secondary click on the row {name}"))
        .emit_by_name::<()>("pressed", &[&1_i32, &4.0_f64, &4.0_f64]);
    drained();
}

/// Emits a long press of a touch on the row named `name`, through the
/// gesture its widget holds for it, which only a touch makes.
fn row_long_press(pane: &FolderPane, name: &str) {
    let press = row_expander(pane, name)
        .observe_controllers()
        .into_iter()
        .filter_map(Result::ok)
        .find_map(|controller| controller.downcast::<gtk::GestureLongPress>().ok())
        .unwrap_or_else(|| panic!("no long press on the row {name}"));
    assert!(press.is_touch_only(), "a pointer's long press opens a menu");
    press.emit_by_name::<()>("pressed", &[&4.0_f64, &4.0_f64]);
    drained();
}

/// Emits a key press on each key controller of the pane's list, the one
/// added last first, as GTK delivers one, until one handles it; whether
/// one did.
fn list_key_pressed(pane: &FolderPane, key: Key, modifiers: ModifierType) -> bool {
    let controllers = pane.list_view().observe_controllers();
    let mut handled = false;
    for position in 0..controllers.n_items() {
        let controller = controllers
            .item(position)
            .and_downcast::<gtk::EventControllerKey>();
        if let Some(controller) = controller.filter(|_| !handled) {
            handled = controller.emit_by_name::<bool>("key-pressed", &[&key, &0_u32, &modifiers]);
        }
    }
    drained();
    handled
}

/// The context menu the pane shows, if any: held by the host around the
/// list, as the kit finds it (`atomos_desktop_kit::menu::shown`).
fn pane_menu(pane: &FolderPane) -> Option<gtk::PopoverMenu> {
    let host = descendants(pane.upcast_ref())
        .into_iter()
        .find(|widget| widget.buildable_id().as_deref() == Some("menu_host"))
        .and_downcast::<adw::Bin>()
        .unwrap_or_else(|| panic!("the pane holds no menu host"));
    atomos_desktop_kit::menu::shown(&host)
}

/// The menu the pane shows, which `how` opened.
fn pane_menu_shown(pane: &FolderPane, how: &str) -> gtk::PopoverMenu {
    pane_menu(pane).unwrap_or_else(|| panic!("no menu {how}"))
}

/// The items of `menu`, in its one group, each its label and action.
fn menu_items(menu: &gtk::PopoverMenu) -> Vec<(String, String)> {
    let model = menu
        .menu_model()
        .unwrap_or_else(|| panic!("the menu has no model"));
    assert_eq!(model.n_items(), 1, "one group");
    let group = model
        .item_link(0, gio::MENU_LINK_SECTION)
        .unwrap_or_else(|| panic!("the menu has no group"));
    let attribute = |index: i32, name: &str| {
        group
            .item_attribute_value(index, name, None)
            .and_then(|value| value.get::<String>())
            .unwrap_or_default()
    };
    (0..group.n_items())
        .map(|index| {
            (
                attribute(index, gio::MENU_ATTRIBUTE_LABEL),
                attribute(index, gio::MENU_ATTRIBUTE_ACTION),
            )
        })
        .collect()
}

/// Chooses the item of `menu` that runs `action`, as GTK runs it: the menu
/// closes, and the action runs from the menu's place among the widgets.
fn menu_item_chosen(menu: &gtk::PopoverMenu, action: &str) {
    menu.popdown();
    activate(menu, action);
}

/// A secondary click on a file's row opens its context menu, "Open" and
/// "Open in Files" in that order, and its "Open" opens the file in the
/// window; a touch's long press on a folder's row opens the menu too, and
/// its "Open" expands the folder, as activating the row does (requirement:
/// R23.18, a context menu on every place a person can right-click;
/// technique: partition by the gesture and by the entry's kind; oracle:
/// the menu the kit finds in its host, the window's pages and the tree's
/// rows).
fn row_menu_opened() {
    let root = scratch();
    place(root.path(), "notes.txt", "notes\n");
    place(root.path(), "folder/inner.txt", "inner\n");
    let (window, pane) = folder_opened(root.path());
    until_rows(&pane, "the tree read", &["folder", "notes.txt"]);
    row_secondary_click(&pane, "notes.txt");
    let shown = pane_menu_shown(&pane, "on a secondary click");
    assert_eq!(
        menu_items(&shown),
        [
            ("_Open".to_owned(), "folder.open-entry".to_owned()),
            (
                "Open in _Files".to_owned(),
                "folder.open-entry-in-files".to_owned()
            ),
        ]
    );
    menu_item_chosen(&shown, "folder.open-entry");
    assert!(
        pane_menu(&pane).is_none(),
        "the menu chosen from stays open"
    );
    until("the file opened", || {
        page(&window)
            .document()
            .file()
            .is_some_and(|file| file.equal(&gio::File::for_path(root.path().join("notes.txt"))))
    });
    row_long_press(&pane, "folder");
    let shown = pane_menu_shown(&pane, "on a long press");
    menu_item_chosen(&shown, "folder.open-entry");
    until_rows(
        &pane,
        "the folder expanded",
        &["folder", "  inner.txt", "notes.txt"],
    );
    // Open on an unfolded folder leaves it unfolded.
    row_long_press(&pane, "folder");
    menu_item_chosen(
        &pane_menu_shown(&pane, "on an unfolded folder"),
        "folder.open-entry",
    );
    drained();
    assert_eq!(rows(&pane), ["folder", "  inner.txt", "notes.txt"]);
    for page in window.pages() {
        page.document().set_modified(false);
    }
    window.destroy();
}

/// The Menu key and Shift+F10 on the list open the context menu of the row
/// selected, for that row, and none where no row is selected; F10 alone
/// and a letter pass on (requirement: R23.18, a context menu opened from
/// the keyboard; technique: decision table over the key, its modifiers
/// and the selection; oracle: the menu the kit finds in its host and the
/// window's pages).
fn row_menu_by_key() {
    let root = scratch();
    place(root.path(), "notes.txt", "notes\n");
    let (window, pane) = folder_opened(root.path());
    until_rows(&pane, "the tree read", &["notes.txt"]);
    assert!(list_key_pressed(&pane, Key::Menu, ModifierType::empty()));
    assert!(pane_menu(&pane).is_none(), "a menu without a selection");
    pane.list_view()
        .model()
        .and_downcast::<gtk::SingleSelection>()
        .unwrap_or_else(|| panic!("the tree has no selection"))
        .set_selected(position_of(&pane, "notes.txt"));
    assert!(list_key_pressed(&pane, Key::F10, ModifierType::SHIFT_MASK));
    pane_menu_shown(&pane, "by Shift+F10").popdown();
    drained();
    // Caps Lock on changes nothing.
    assert!(list_key_pressed(
        &pane,
        Key::F10,
        ModifierType::SHIFT_MASK | ModifierType::LOCK_MASK
    ));
    pane_menu_shown(&pane, "by Shift+F10 with Caps Lock").popdown();
    drained();
    assert!(pane_menu(&pane).is_none(), "the closed menu is shown");
    assert!(!list_key_pressed(&pane, Key::F10, ModifierType::empty()));
    assert!(!list_key_pressed(&pane, Key::a, ModifierType::empty()));
    assert!(pane_menu(&pane).is_none(), "a menu by another key");
    assert!(list_key_pressed(&pane, Key::Menu, ModifierType::empty()));
    let shown = pane_menu_shown(&pane, "by the Menu key");
    menu_item_chosen(&shown, "folder.open-entry");
    until("the selected file opened", || {
        page(&window)
            .document()
            .file()
            .is_some_and(|file| file.equal(&gio::File::for_path(root.path().join("notes.txt"))))
    });
    for page in window.pages() {
        page.document().set_modified(false);
    }
    window.destroy();
}

/// A row's "Open in Files" opens the row's own entry's folder in the app
/// that opens folders, not the pane's folder: a folder itself, a file's
/// folder; the menu's items before any row's menu opened open nothing
/// (requirement: R23.18, the row's menu acts on its row; technique:
/// partition by the entry's kind, and no row; oracle: the folders the app
/// is asked to open, by D-Bus activation's `Open`, and the window's pages).
fn row_in_files() {
    let root = scratch();
    place(root.path(), "notes.txt", "notes\n");
    place(root.path(), "folder/inner.txt", "inner\n");
    let (window, pane) = folder_opened(root.path());
    until_rows(&pane, "the tree read", &["folder", "notes.txt"]);
    folders_app_installed();
    let folders = App::served(FOLDERS).unwrap_or_else(|error| panic!("{}", said(&error)));
    let address = |path: &Path| vec![gio::File::for_path(path).uri().to_string()];
    let pages = window.pages().len();
    activate(&pane, "folder.open-entry");
    activate(&pane, "folder.open-entry-in-files");
    drained();
    assert_eq!(window.pages().len(), pages, "a page opened for no row");
    row_secondary_click(&pane, "notes.txt");
    menu_item_chosen(
        &pane_menu_shown(&pane, "on a file's row"),
        "folder.open-entry-in-files",
    );
    assert_eq!(folders_opened(&folders, 1), [address(root.path())]);
    row_secondary_click(&pane, "folder");
    menu_item_chosen(
        &pane_menu_shown(&pane, "on a folder's row"),
        "folder.open-entry-in-files",
    );
    assert_eq!(
        folders_opened(&folders, 2),
        [address(root.path()), address(&root.path().join("folder"))]
    );
    window.destroy();
    drop(folders);
    folders_app_removed();
}
