// SPDX-License-Identifier: GPL-3.0-or-later

//! The memory budget of roadmap M22.27: with a 15-megapixel photo shown
//! whole -- zoomed to 100 %, so that every stored pixel is held and drawn
//! -- the Image Viewer holds at most 150 MiB: the row asks 200 MiB, the
//! rulebook's R22.9 150 MiB with a typical document, and the stricter
//! governs.
//!
//! The measure is the proportional set size of the process
//! (`/proc/self/smaps_rollup`'s `Pss`, proc(5)), the one the desktop's
//! QEMU budgets read of an app (`crates/atomos-cli/tests/fixtures/desktop/
//! memory-budgets.tsv`). The process is this target's alone: the harness
//! on its headless display and this one test, so that no other test's
//! windows, pictures or caches count. The decode helper is a process of
//! its own, confined and ended with the picture, and is not the app's
//! memory. The photo is written before the window is made and its bytes
//! dropped, so that what is measured is what the program holds.

use std::path::Path;
use std::process::ExitCode;

use adw::prelude::*;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::picture;
use atomos_desktop_testkit::session::Services;
use atomos_desktop_testkit::wait::{drained, until, until_telling};
use atomos_image_viewer::application;
use atomos_image_viewer::viewer::page;
use atomos_image_viewer::window::Window;

use linked::{HELPER, helper, helper_path};

#[path = "common/linked.rs"]
mod linked;
#[path = "common/pictures.rs"]
#[expect(
    dead_code,
    reason = "the window tests' quadrants are shared with this target, which shows only a photo"
)]
mod pictures;

/// The budget: 150 MiB, R22.9's, stricter than the row's 200 MiB.
const BUDGET_KIB: u64 = 150 * 1024;

/// A 15-megapixel photo's sides: 4480 by 3360, 15.05 million pixels, a
/// 4:3 camera's.
const PHOTO: (u32, u32) = (4480, 3360);

fn main() -> ExitCode {
    let named = std::env::current_exe().ok().and_then(|path| {
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
    });
    if named.as_deref() == Some(HELPER) {
        helper();
    }
    // A resource budget is judged in every build but the one measured for
    // coverage, as `atomos_testkit::budget`'s trials are (§5d rule 45):
    // there every counter the helper passes is processor time of its own,
    // and a photo at this size outlasts the helper's limit of it.
    let test = if cfg!(coverage) {
        Test::ignored(
            "a_fifteen_megapixel_photo_shown_whole_stays_within_150_mib",
            "a resource budget: judged in a build not measured for coverage",
            budget,
        )
    } else {
        Test::new("a_fifteen_megapixel_photo_shown_whole_stays_within_150_mib", budget)
    };
    Harness::new(vec![test])
        .schemas(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/settings"))
        .data(concat!(env!("CARGO_MANIFEST_DIR"), "/data"))
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The proportional set size of the process `process` names under
/// `/proc`, in KiB.
fn proportional_kib(process: &str) -> Option<u64> {
    let rollup = std::fs::read_to_string(format!("/proc/{process}/smaps_rollup")).ok()?;
    rollup
        .lines()
        .find_map(|line| line.strip_prefix("Pss:"))
        .and_then(|value| value.trim().trim_end_matches("kB").trim().parse().ok())
}

/// Verifies: M22.27, R22.9. Technique: scenario. Oracle: specification (the
/// roadmap row's 200 MiB and R22.9's stricter 150 MiB, against the
/// process's `Pss`).
///
/// The 15-megapixel photo shown whole, and the process's memory then: a
/// resource measurement against a budget.
#[expect(
    clippy::print_stderr,
    reason = "the measurement is the test's own line, which the harness shows with the test, no tool's output (CONTRIBUTING.md §6b)"
)]
fn budget() {
    let folder = tempfile::Builder::new()
        .prefix("memory-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let path = {
        let (width, height) = PHOTO;
        let encoded = pictures::png(width, height, &pictures::photo_pixels(width, height));
        pictures::written(folder.path(), "photo.png", &encoded)
    };
    let _ = Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let helper = helper_path();
    let application = application::application(&helper);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_desktop_kit::program::set_settings(
        &application,
        &gio::Settings::new(atomos_image_viewer::settings::SCHEMA),
    );
    let window = Window::new(&application, &helper);
    window.set_default_size(1280, 800);
    window.present();
    window.open(&path);
    let viewer = window.viewer();
    until_telling(
        "the photo shown",
        || viewer.page() != page::LOADING,
        || format!("the page {}", viewer.page()),
    );
    assert_eq!(viewer.page(), page::SHOWN, "{}", viewer.failure());
    gtk::prelude::WidgetExt::activate_action(&window, "win.zoom-to-exact-100", None)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (width, height) = PHOTO;
    until("the whole photo held", || {
        viewer.texture().is_some_and(|frame| {
            u32::try_from(frame.width()).ok() == Some(width)
                && u32::try_from(frame.height()).ok() == Some(height)
        })
    });
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drained();
    let held = proportional_kib("self").unwrap_or_else(|| panic!("no Pss in smaps_rollup"));
    eprintln!(
        "the Image Viewer holds {held} KiB with a {width}x{height} photo shown whole (budget {BUDGET_KIB} KiB)"
    );
    assert!(
        held <= BUDGET_KIB,
        "{held} KiB held, past the budget of {BUDGET_KIB} KiB"
    );
    window.destroy();
}
