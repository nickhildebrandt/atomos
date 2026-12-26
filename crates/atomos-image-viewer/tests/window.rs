// SPDX-License-Identifier: GPL-3.0-or-later

//! The Image Viewer on a headless display (roadmap M22.27, Loupe 48.1's
//! view mode): its window empty and with a picture, as a person and a
//! screen reader meet it; a picture shown upright as its file asks, turned,
//! zoomed, moved and fitted again; the folder's pictures stepped through
//! in their order; the pictures it cannot show and why; the clipboard, the
//! fullscreen, the keys, the dialogs, the translations, the styles and the
//! command line; and the window held to the rulebook's interaction
//! patterns (§23).
//!
//! Every picture is decoded by the decode helper itself: this program,
//! linked under the helper's name, is the helper (`main`), confined as the
//! installed one confines itself; linked as `atomos-picture-loader-once`
//! it is a helper that answers one frame and then ends, as a helper that
//! crashed would; linked under the program's name, it is the Image Viewer
//! as a person starts it, decoding by the helper linked from it. The
//! pictures are written by the tests (`tests/common/pictures.rs`).
//!
//! Each test names what it verifies (M22.27's view mode, the rulebook's
//! rules), its technique and its oracle in its doc comment's first line,
//! the trace (CONTRIBUTING.md §7a): the oracles are Loupe's behaviour as
//! its source states it, the EXIF specification's orientations, the
//! model's view as its own tests hold it, and the reference pictures and
//! accessibility trees under `tests/golden/<topic>/`, which
//! `ATOMOS_BLESS=1` writes anew.

use std::fs::File;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use adw::prelude::*;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::session::Services;
use atomos_desktop_testkit::wait::{drained, until_telling};
use atomos_desktop_testkit::{accessibility, picture};
use atomos_image_viewer::application;
use atomos_image_viewer::settings::SCHEMA;
use atomos_image_viewer::viewer::page;
use atomos_image_viewer::window::Window;
use atomos_syscall::net::{RecvFlags, recvmsg};

use linked::{HELPER, helper, helper_path, linked_as};

#[path = "window/interaction.rs"]
mod interaction;
#[path = "common/linked.rs"]
mod linked;
#[path = "common/pictures.rs"]
mod pictures;
#[path = "window/viewing.rs"]
mod viewing;

/// A helper that answers its first request and then ends.
const ONCE: &str = "atomos-picture-loader-once";

fn main() -> ExitCode {
    let named = std::env::current_exe().ok().and_then(|path| {
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
    });
    match named.as_deref() {
        Some(HELPER) => helper(),
        Some(ONCE) => helper_once(),
        _ => {}
    }
    let mut tests = vec![
        Test::new("an_empty_window_asks_for_images", empty),
        Test::new("the_command_line_answers_alone", command_line),
        Test::ignored(
            "the_compiled_schema_fixture_is_glib_s",
            "an oracle: needs glib-compile-schemas, and the mechanism stage runs it",
            compiled_schema,
        ),
    ];
    tests.extend(viewing::viewing_tests());
    tests.extend(interaction::interaction_tests());
    Harness::new(tests)
        .language(|directory| application::PROGRAM.translate_from(directory))
        .schemas(fixture("settings"))
        .data(concat!(env!("CARGO_MANIFEST_DIR"), "/data"))
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// A helper confined as the installed one, that answers the first request
/// and then ends, as a helper that crashed after its first frame would:
/// the request read with the one memory beside it, the frame written into
/// that memory and its header sent, as the helper's own work does
/// (decision 0247, §3).
fn helper_once() -> ! {
    let mut given = atomos_picture_loader::given();
    atomos_picture_loader::confine();
    if let Ok(atomos_picture_loader::Given { image, channel }) = &mut given {
        // Read through `take`, as the helper reads: a file read whole asks
        // its size by `statx` first, a call off the helper's list.
        let mut bytes = Vec::new();
        let mut request = [0; atomos_picture::protocol::REQUEST_LENGTH + 1];
        if image
            .take(atomos_picture::protocol::MAXIMUM_IMAGE_BYTES)
            .read_to_end(&mut bytes)
            .is_ok()
            && let Ok(received) = recvmsg(&*channel, &mut request, RecvFlags::empty())
            && let Ok(request) =
                atomos_picture::protocol::Request::read(&request[..received.length])
            && let Ok([memory]) = <[OwnedFd; 1]>::try_from(received.descriptors)
            && let Ok(answer) = atomos_picture_loader::answer(&bytes, request)
        {
            let _ = atomos_picture_loader::memory::handed(channel, &answer, &File::from(memory));
        }
    }
    std::process::exit(0);
}

/// This program linked as a helper that answers once.
pub(crate) fn once_path() -> PathBuf {
    linked_as(ONCE)
}

/// A fixture directory of this target's.
pub(crate) fn fixture(topic: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(topic)
}

/// A golden of this target's.
pub(crate) fn golden(topic: &str, file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(topic)
        .join(file)
}

/// An error said whole.
pub(crate) fn said(error: &dyn std::error::Error) -> String {
    atomos_error::said(error)
}

/// A directory of the test's own under the target directory, removed
/// when it ends (CONTRIBUTING.md section 5d, rule 31).
pub(crate) fn scratch(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

thread_local! {
    /// The Image Viewer: one per process, as `GApplication` exports one
    /// object per identifier on the bus.
    static APPLICATION: adw::Application = application::application(&helper_path());
}

/// The Image Viewer, registered: its startup has run.
pub(crate) fn registered() -> adw::Application {
    // The session manager's fake, before GTK looks for the session manager
    // as the application starts up.
    let _ = Services::get().unwrap_or_else(|error| panic!("{}", said(&error)));
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    application
}

/// The settings, reset to their defaults.
pub(crate) fn fresh_settings() -> gio::Settings {
    let settings = gio::Settings::new(SCHEMA);
    if let Some(schema) = settings.settings_schema() {
        for key in schema.list_keys() {
            settings.reset(&key);
        }
    }
    settings
}

/// A window of the Image Viewer, presented and drawn, its settings fresh.
pub(crate) fn window() -> Window {
    let application = registered();
    atomos_desktop_kit::program::set_settings(&application, &fresh_settings());
    let window = Window::new(&application, &helper_path());
    window.set_default_size(900, 700);
    window.present();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    window
}

/// Opens `path` in `window` and waits until the window shows it or says
/// why it cannot, and has drawn it.
#[track_caller]
pub(crate) fn opened(window: &Window, path: &Path) {
    window.open(path);
    settled(window);
}

/// Waits until `window` neither loads a picture nor asks for its whole,
/// and has drawn what it shows.
#[track_caller]
pub(crate) fn settled(window: &Window) {
    let viewer = window.viewer();
    until_telling(
        "the picture shown or refused",
        || viewer.page() != page::LOADING,
        || format!("the page {}", viewer.page()),
    );
    drained();
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The window's picture held to `golden(topic, "window.png")` and its
/// accessibility tree to `golden(topic, "tree.txt")`; no control unnamed.
#[track_caller]
pub(crate) fn compared(window: &Window, topic: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    let tree = accessibility::tree(window);
    accessibility::compare(&tree, &golden(topic, "tree.txt"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    assert_eq!(
        accessibility::unnamed(window),
        Vec::<String>::new(),
        "{topic}"
    );
}

/// Whether `window`'s action `name` may run now.
pub(crate) fn enabled(window: &Window, name: &str) -> bool {
    window.is_action_enabled(name)
}

/// Verifies: M22.27, R23.6. Technique: partition. Oracle: specification
/// (Loupe 48.1's `window.ui` and its actions' enabled states), approved
/// (the golden `empty/`).
///
/// The empty window (Loupe's status page): the program's name as its
/// title, the status page asking for images, and no command on a picture
/// enabled.
fn empty() {
    let window = window();
    assert_eq!(window.title().as_deref(), Some("Image Viewer"));
    assert_eq!(window.viewer().page(), page::EMPTY);
    assert!(window.is_empty());
    for action in [
        "copy-image",
        "rotate-cw",
        "rotate-ccw",
        "zoom-in",
        "zoom-out",
        "zoom-best-fit",
        "zoom-to-exact-100",
        "previous",
        "next",
        "first",
        "last",
        "leave-fullscreen",
    ] {
        assert!(!enabled(&window, action), "{action} is enabled");
    }
    for action in ["open", "toggle-fullscreen"] {
        assert!(enabled(&window, action), "{action} is not enabled");
    }
    compared(&window, "empty");
    window.destroy();
}

/// Verifies: R13.3. Technique: partition. Oracle: specification (decision
/// 0068's version line, GLib's options).
///
/// The command line, the program run as a person runs it: `--version`
/// says the program's line and `--help` its options, without a display; a
/// picture given to a launch without a display ends it.
fn command_line() {
    let run = |arguments: &[&str]| {
        atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-image-viewer"))
            .args(arguments)
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env("GSETTINGS_SCHEMA_DIR", fixture("settings"))
            .output()
            .unwrap_or_else(|error| panic!("{}", said(&error)))
    };
    let version = run(&["--version"]);
    assert_eq!(version.status.code(), Some(0), "{version:?}");
    assert!(String::from_utf8_lossy(&version.stdout).starts_with("atomos-image-viewer "));
    let help = run(&["--help"]);
    assert_eq!(help.status.code(), Some(0), "{help:?}");
    assert!(String::from_utf8_lossy(&help.stdout).contains("--version"));
}

/// Verifies: R8.4. Technique: differential. Oracle: reference
/// (`glib-compile-schemas --strict`).
///
/// The committed `gschemas.compiled` is the one GLib's compiler makes of
/// the schema (§5d rule 32).
fn compiled_schema() {
    let directory = scratch("schemas-");
    let status = atomos_testkit::run::command("/usr/bin/glib-compile-schemas")
        .arg("--strict")
        .arg("--targetdir")
        .arg(directory.path())
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("data"))
        .status()
        .unwrap_or_else(|error| {
            panic!(
                "glib-compile-schemas could not be started: {}",
                said(&error)
            )
        });
    assert!(status.success(), "glib-compile-schemas: {status}");
    let compiled = |path: &Path| {
        std::fs::read(path).unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)))
    };
    assert!(
        compiled(&directory.path().join("gschemas.compiled"))
            == compiled(&fixture("settings").join("gschemas.compiled")),
        "the committed gschemas.compiled is not the schema's: run tests/fixtures/settings/make-fixtures.sh"
    );
}
