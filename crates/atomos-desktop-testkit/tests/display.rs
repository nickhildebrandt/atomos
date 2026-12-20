// SPDX-License-Identifier: Apache-2.0

//! The harness on its own display: where a test's process draws, what it
//! sees of the machine, a widget held to its reference picture, its
//! accessibility tree read, and a language compiled for it.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::{accessibility, display, picture, translations};
use gtk::prelude::*;

/// The variable that makes this target's blessing test write a reference
/// picture where it names, in a process of its own started with
/// `ATOMOS_BLESS=1`.
const REFERENCE: &str = "ATOMOS_DESKTOP_TEST_REFERENCE";

/// The cache directory this target names in place of the display's.
const CACHE: &str = concat!(env!("CARGO_TARGET_TMPDIR"), "/display-cache");

fn main() -> ExitCode {
    let tests = vec![
        Test::new("the_tests_draw_on_the_headless_display", headless),
        Test::new("a_label_is_drawn_as_its_reference", label_drawn),
        Test::new("a_changed_label_differs_from_its_reference", label_changed),
        Test::new("a_reference_of_another_size_is_refused", other_size),
        Test::new(
            "a_missing_reference_is_said_with_the_remedy",
            missing_reference,
        ),
        Test::new("a_widget_never_drawn_draws_nothing", nothing_drawn),
        Test::new("a_window_given_no_time_has_not_settled", unsettled),
        Test::new("blessing_writes_the_reference", blessing),
        Test::new("the_tree_names_each_accessible_and_what_it_shows", tree),
        Test::new("a_control_without_a_name_is_found", unnamed),
        Test::new("a_tree_is_held_to_its_golden", tree_golden),
        Test::new("a_language_is_compiled_for_the_test_s_locale", compiled),
        Test::new("a_catalogue_that_cannot_be_compiled_is_said", uncompiled),
        Test::new(
            "a_variable_the_target_names_replaces_the_display_s",
            environment,
        ),
    ];
    Harness::new(tests)
        .environment("XDG_CACHE_HOME", CACHE)
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
}

/// A golden of this target's.
fn golden(id: &str, file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(id)
        .join(file)
}

/// A directory of the test's own (§5d rule 31).
fn directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("display-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
}

/// A window holding `child`, presented and drawn.
fn shown(child: &impl IsA<gtk::Widget>) -> gtk::Window {
    let window = gtk::Window::builder().child(child).build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    window
}

/// A label's window, drawn.
fn label(text: &str) -> gtk::gdk::Texture {
    let window = shown(&gtk::Label::new(Some(text)));
    let drawn = picture::rendered(&window)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    window.destroy();
    drawn
}

fn headless() {
    let display = gtk::gdk::Display::default().unwrap_or_else(|| panic!("no display"));
    assert_eq!(display.type_().name(), "GdkWaylandDisplay");
    let runtime =
        std::env::var_os("XDG_RUNTIME_DIR").unwrap_or_else(|| panic!("no runtime directory"));
    let home = std::env::var_os("HOME").unwrap_or_else(|| panic!("no home"));
    assert!(
        Path::new(&home).starts_with(&runtime),
        "{} under {}",
        Path::new(&home).display(),
        Path::new(&runtime).display()
    );
    assert_eq!(
        std::env::var_os("LC_MESSAGES"),
        Some(display::LOCALE.into())
    );
    assert_eq!(std::env::var_os("LANGUAGE"), None);
    assert_eq!(
        gtk::glib::language_names()
            .first()
            .map(ToString::to_string)
            .as_deref(),
        Some(display::LOCALE)
    );
    // The system's data, its themes and MIME database, and none of the
    // programs the machine has installed.
    let data = std::env::var_os("XDG_DATA_DIRS").unwrap_or_else(|| panic!("no data directories"));
    let data = Path::new(&data);
    assert_eq!(data, Path::new(&runtime).join("share"));
    assert!(data.join("icons").is_dir());
    assert!(data.join("mime").is_dir());
    assert!(!data.join("applications").exists());
    assert_eq!(
        gtk::gio::AppInfo::default_for_type("text/html", false).map(|info| info.id()),
        None
    );
}

fn label_drawn() {
    picture::compare(&label("atomos"), &golden("picture", "label.png"))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
}

fn label_changed() {
    let (drawn, changed) = (label("atomos"), label("at0mos"));
    let difference = picture::difference(&drawn, &changed).unwrap_or_else(|| panic!("one size"));
    assert!(
        difference.pixels > 0 && difference.largest > picture::TOLERANCE,
        "{difference:?}"
    );
    assert_eq!(
        picture::difference(&drawn, &drawn),
        Some(picture::Difference::default())
    );
    let differs = picture::compare(&changed, &golden("picture", "label.png"))
        .map(|()| "the same")
        .expect_err("a changed label");
    assert!(
        matches!(differs, picture::Error::Differs { .. }),
        "{differs:?}"
    );
    assert!(atomos_journal::said(&differs).contains("ATOMOS_BLESS=1"));
}

fn other_size() {
    let wider = label("atomos, a label far wider than the window its reference shows");
    assert_eq!(picture::difference(&wider, &label("atomos")), None);
    let refused = picture::compare(&wider, &golden("picture", "label.png"))
        .map(|()| "the same")
        .expect_err("another size");
    assert!(
        matches!(refused, picture::Error::Size { .. }),
        "{refused:?}"
    );
}

fn missing_reference() {
    let directory = directory();
    let unreadable = picture::compare(&label("atomos"), &directory.path().join("none.png"))
        .map(|()| "the same")
        .expect_err("no reference");
    assert!(
        matches!(unreadable, picture::Error::Unreadable { .. }),
        "{unreadable:?}"
    );
    assert!(atomos_journal::said(&unreadable).contains("write it with ATOMOS_BLESS=1"));
}

fn nothing_drawn() {
    let empty = picture::rendered(&gtk::Label::new(Some("never shown")))
        .map(|_| "drawn")
        .expect_err("never drawn");
    assert!(matches!(empty, picture::Error::Empty), "{empty:?}");
}

fn unsettled() {
    let window = gtk::Window::new();
    let undrawn = picture::presented_within(&window, Duration::ZERO)
        .map(|()| "settled")
        .expect_err("no time");
    assert!(matches!(undrawn, picture::Error::Undrawn(_)), "{undrawn:?}");
    window.destroy();
}

/// Writes the reference `REFERENCE` names -- a picture, or a tree where it
/// ends in `.txt` -- with `ATOMOS_BLESS=1`, in the process this test
/// starts; and in this one, starts it for references in a new directory,
/// under a file, that are a directory and that are the root, and holds
/// what each did.
fn blessing() {
    if let Some(reference) = std::env::var_os(REFERENCE) {
        let reference = Path::new(&reference);
        if reference
            .extension()
            .is_some_and(|extension| extension == "txt")
        {
            accessibility::compare("Generic GtkBox\n", reference)
                .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        } else {
            picture::compare(&label("atomos"), reference)
                .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        }
        return;
    }
    let directory = directory();
    let file = directory.path().join("file");
    std::fs::write(&file, "").unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let blessed = |reference: &Path| {
        let binary = std::env::current_exe()
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let output = Command::new(binary)
            .args(["--exact", "blessing_writes_the_reference"])
            .env("ATOMOS_BLESS", "1")
            .env(REFERENCE, reference)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    };
    let picture = directory.path().join("new/label.png");
    let (blessed_picture, said) = blessed(&picture);
    assert!(blessed_picture, "{said}");
    picture::compare(&label("atomos"), &picture)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let tree = directory.path().join("new/tree.txt");
    let (blessed_tree, said) = blessed(&tree);
    assert!(blessed_tree, "{said}");
    accessibility::compare("Generic GtkBox\n", &tree)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    for (reference, expected) in [
        (file.join("label.png"), "its directory could not be made"),
        (
            directory.path().to_owned(),
            "GDK could not write it as a PNG file",
        ),
        (PathBuf::from("/"), "GDK could not write it as a PNG file"),
        (file.join("tree.txt"), "the tree could not be written to"),
    ] {
        let (succeeded, said) = blessed(&reference);
        assert!(
            !succeeded && said.contains("could not be written to") && said.contains(expected),
            "{said}"
        );
    }
}

fn tree() {
    let column = gtk::Box::new(gtk::Orientation::Vertical, 6);
    column.append(&gtk::Label::new(Some("Result")));
    // A direction mark nobody sees and a letter outside ASCII, escaped.
    column.append(&gtk::Label::new(Some("\u{200e}\u{3c0}")));
    column.append(&gtk::Button::with_label("Solve"));
    let entry = gtk::Entry::new();
    entry.set_text("1+1");
    column.append(&entry);
    let described = gtk::Button::with_label("Clear");
    described.update_property(&[gtk::accessible::Property::Description("Clears the display")]);
    column.append(&described);
    let pages = gtk::Stack::new();
    pages.add_titled(&gtk::Label::new(Some("Basic")), Some("basic"), "Basic");
    // The other page's content is kept out of sight by its stack, and so
    // is not told; the page itself is, as GTK tells it.
    pages.add_titled(
        &gtk::Label::new(Some("Advanced")),
        Some("advanced"),
        "Advanced",
    );
    column.append(&pages);
    let hidden = gtk::Button::with_label("Hidden");
    hidden.set_visible(false);
    column.append(&hidden);
    let window = shown(&column);
    let read = accessibility::tree(&column);
    window.destroy();
    assert_eq!(
        read,
        "Generic GtkBox\n\
         \x20 Label GtkLabel \"Result\" [named]\n\
         \x20 Label GtkLabel \"\\u{200e}\\u{3c0}\" [named]\n\
         \x20 Button GtkButton \"Solve\" [named]\n\
         \x20   Label GtkLabel \"Solve\" [named]\n\
         \x20 TextBox GtkEntry \"1+1\"\n\
         \x20   None GtkText \"1+1\"\n\
         \x20 Button GtkButton \"Clear\" [named] [described]\n\
         \x20   Label GtkLabel \"Clear\" [named]\n\
         \x20 Group GtkStack\n\
         \x20   TabPanel GtkStackPage [named]\n\
         \x20     Label GtkLabel \"Basic\" [named]\n\
         \x20   TabPanel GtkStackPage [named]\n"
    );
}

fn unnamed() {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let icon = gtk::Button::from_icon_name("edit-clear-symbolic");
    icon.set_widget_name("clear");
    row.append(&icon);
    let labelled = gtk::Button::from_icon_name("edit-undo-symbolic");
    labelled.update_property(&[gtk::accessible::Property::Label("Undo")]);
    row.append(&labelled);
    row.append(&gtk::Button::with_label("Solve"));
    let texted = gtk::Button::new();
    texted.set_child(Some(&gtk::Label::new(Some("Bit 3"))));
    row.append(&texted);
    let window = shown(&row);
    let found = accessibility::unnamed(&row);
    window.destroy();
    assert_eq!(found, ["Button GtkButton \"clear\""]);
}

fn compiled() {
    let directory = directory();
    let po = directory.path().join("de.po");
    std::fs::write(
        &po,
        "msgid \"\"\nmsgstr \"Content-Type: text/plain; charset=UTF-8\\n\"\n\nmsgid \"Solve\"\nmsgstr \"L\u{f6}sen\"\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let locale = translations::compiled(&po, "atomos-testkit-test", directory.path())
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let mo = locale
        .path()
        .join(display::LOCALE)
        .join("LC_MESSAGES/atomos-testkit-test.mo");
    let written =
        std::fs::read(&mo).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let read =
        translations::read(&po).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(written, read.mo());
}

fn uncompiled() {
    let directory = directory();
    let absent = translations::compiled(&directory.path().join("absent.po"), "x", directory.path())
        .map(|_| ())
        .expect_err("no file");
    assert!(
        matches!(absent, translations::Error::Unreadable { .. }),
        "{absent:?}"
    );
    let broken = directory.path().join("broken.po");
    std::fs::write(&broken, "msgid \"unterminated\n")
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let unread = translations::compiled(&broken, "x", directory.path())
        .map(|_| ())
        .expect_err("no PO file");
    assert!(
        matches!(unread, translations::Error::Catalogue { .. }),
        "{unread:?}"
    );
    let po = directory.path().join("empty.po");
    std::fs::write(&po, "").unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let unwritten = translations::compiled(&po, "x", &directory.path().join("absent"))
        .map(|_| ())
        .expect_err("no directory");
    assert!(
        matches!(unwritten, translations::Error::Unwritten(_)),
        "{unwritten:?}"
    );
}

fn tree_golden() {
    let directory = directory();
    let golden = directory.path().join("tree.txt");
    let missing = accessibility::compare("Generic GtkBox\n", &golden)
        .map(|()| "the same")
        .expect_err("no golden");
    assert!(
        matches!(missing, accessibility::Error::Unreadable { .. }),
        "{missing:?}"
    );
    std::fs::write(&golden, "Generic GtkBox\n  Button GtkButton\n")
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    accessibility::compare("Generic GtkBox\n  Button GtkButton\n", &golden)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    for (tree, line, written, expected) in [
        (
            "Generic GtkBox\n  Label GtkLabel\n",
            2,
            "  Label GtkLabel",
            "  Button GtkButton",
        ),
        ("Generic GtkBox\n", 2, "", "  Button GtkButton"),
        ("Generic GtkBox\n  Button GtkButton", 3, "", ""),
    ] {
        let differs = accessibility::compare(tree, &golden)
            .map(|()| "the same")
            .expect_err(tree);
        let accessibility::Error::Differs {
            line: at,
            written: ours,
            golden: theirs,
            ..
        } = &differs
        else {
            panic!("{differs:?}");
        };
        assert_eq!(
            (*at, ours.as_str(), theirs.as_str()),
            (line, written, expected),
            "{tree:?}"
        );
        assert!(atomos_journal::said(&differs).contains("ATOMOS_BLESS=1"));
    }
}

/// A variable the target names is the tests' process's, in place of the
/// display's own of the name.
fn environment() {
    assert_eq!(
        std::env::var_os("XDG_CACHE_HOME"),
        Some(std::ffi::OsString::from(CACHE))
    );
}
