// SPDX-License-Identifier: Apache-2.0

//! A Vulkan client presenting in FIFO mode, as Mesa's WSI drives one
//! (rules R22.62): `vkcube`, on the desktop machine's software Vulkan
//! (lavapipe), presents a fixed number of frames in FIFO mode -- once on
//! the screen, once with its window on a workspace not shown -- and ends
//! both times. Two oracles:
//!
//! - **Its own requests.** Run with `WAYLAND_DEBUG=client`, the cube says
//!   every request its WSI sends: in FIFO mode, Mesa 25 waits for a
//!   barrier at each present where the compositor serves fifo-v1, and
//!   for a frame callback where it does not.
//! - **Its end.** A client waiting for frame callbacks while nobody sees
//!   its window waits for good -- a frame answers only the callbacks of a
//!   surface seen (R22.29) -- and the cube's unit is stopped at its bound;
//!   waiting for barriers, which no barrier left standing holds while
//!   nobody sees it, it presents to its count and ends.
//!
//! The other workspace is shown by Super+Page Down, GNOME's key, once the
//! cube's window is on the screen, and the cube is read still running
//! after the screen shows the empty workspace, which it shows still.
//!
//! Which of the session's ways lets a covered client go on is not told
//! apart here: its barrier ignored, the frames its target times ask for,
//! or the frames its own commits ask for each keep it going alone, as
//! breakers showed (2026-12-25). The first is held by the compositor's
//! session test of a covered client.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::process::Stdio;
use std::time::Instant;

use atomos_palette::BACKGROUND;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_machines::qemu::{Machine, PoweredOn};

use super::desktop::{
    BAR_HEIGHT, DesktopMachine, a_desktop_built_with, a_desktop_started, as_ada, below_the_bar,
    first_screen_that, until_logged_in,
};
use super::login::ssh_as;

/// The frames the cube presents on the screen: a few seconds' worth where
/// the software rasteriser draws the screen several times a second.
const FRAMES: u32 = 60;

/// The frames it presents to be covered: paced at the screen's refresh,
/// 25 s, far past the second the steps that cover it take, and within
/// [`Timeout::Boot`] even at the 95 ms a frame the software rasteriser
/// took on the screen (2026-12-25).
const COVERED_FRAMES: u32 = 1500;

/// The least a frame of the covered cube takes, in milliseconds: the
/// machine's screen refreshes at 60 Hz, every 16.67 ms, and Mesa times each
/// present a refresh after the one before (commit-timing-v1), which the
/// compositor holds a hidden surface to. Covered, 1500 frames took 25.3 s.
const PACED_FRAME_MS: u32 = 16;

/// The share of the screen below the top bar in the desktop's background
/// where no window is shown: the empty desktop's, as
/// [`every_app_stopped`](super::desktop::every_app_stopped) holds it.
const EMPTY: f64 = 0.99;

/// The cube's unit in `ada`'s service manager.
const CUBE: &str = "atomos-test-cube";

/// The packages the machine carries beside the desktop's: `socat`, as
/// every desktop machine of the tests, and the cube with the software
/// Vulkan it draws on (lavapipe) -- a machine whose configuration names no
/// graphics category carries neither.
const PACKAGES: [&str; 3] = ["socat", "vulkan-tools", "mesa-vulkan-drivers"];

/// The desktop machine of [`super::desktop::a_desktop_machine`], built in
/// `at` with [`PACKAGES`], and powered on: its session, `ada` logging in
/// by the key it was built with, handed out once its claims are told
/// ([`PoweredOn::session`]).
pub(crate) fn a_desktop_machine_with_the_cube(at: &Path) -> PoweredOn<DesktopMachine> {
    let key = a_desktop_built_with(at, &PACKAGES);
    a_desktop_started(at, at, &key, super::desktop::PROCESSORS)
}

/// What the cube's run says, read from the script's lines `<name>=<value>`.
struct Ran {
    /// The unit's exit status, as `systemd-run --wait` returns it.
    status: u32,
    /// The barriers it waited for: `wp_fifo_v1.wait_barrier` requests.
    barriers: u32,
    /// How long it ran, in milliseconds, as the machine's clock says.
    took_ms: u32,
}

/// The number `name` has in `said`'s lines `<name>=<value>`.
fn said_number(said: &str, name: &str) -> u32 {
    said.lines()
        .find_map(|line| line.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no {name} in:\n{said}"))
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("{name} is no number in:\n{said}"))
}

/// The script that runs the cube in `ada`'s service manager, as her apps
/// are, in FIFO mode (`--present_mode 2`) for `frames` frames and `bound`
/// at the most, its requests written to a file and counted, and says how
/// it ended and how long it took.
fn script(frames: u32, bound: Timeout) -> String {
    let bound = bound.duration().as_secs();
    format!(
        "log=\"$XDG_RUNTIME_DIR/{CUBE}.log\"; begun=$(date +%s%N); \
         systemd-run --user --wait --collect --unit={CUBE} -p RuntimeMaxSec={bound} \
         -p StandardOutput=truncate:\"$log\" -p StandardError=append:\"$log\" \
         -E WAYLAND_DEBUG=client \
         vkcube --wsi wayland --present_mode 2 --c {frames} 2>&1; \
         status=$?; ended=$(date +%s%N); \
         echo status=$status; \
         echo took_ms=$(( (ended - begun) / 1000000 )); \
         echo barriers=$(grep -c 'wp_fifo_v1#[0-9]*\\.wait_barrier()' \"$log\"); \
         echo callbacks=$(grep -c 'wl_surface#[0-9]*\\.frame(' \"$log\"); \
         echo timestamps=$(grep -c 'wp_commit_timer_v1#[0-9]*\\.set_timestamp(' \"$log\"); \
         true"
    )
}

/// Says how long after the covered cube's start the test reached `what`,
/// so that a failed run shows which step took its time.
fn step_timed(what: &str, started: Instant) {
    println!(
        "{what}: {:.1} s after the cube started",
        started.elapsed().as_secs_f64()
    );
}

/// What the cube's run said, printed under `what`.
fn cube_ran(said: &str, what: &str) -> Ran {
    println!("{what}:\n{said}");
    Ran {
        status: said_number(said, "status"),
        barriers: said_number(said, "barriers"),
        took_ms: said_number(said, "took_ms"),
    }
}

/// The cube presents its frames on the screen of `machine`'s session,
/// reached through `port` with `ada`'s `key`, waiting for fifo-v1's
/// barrier at each, and again, to its end, with its window on a workspace
/// not shown.
pub(crate) fn a_cube_in_fifo_mode_runs_to_its_end_shown_and_covered(
    machine: &Machine,
    port: u16,
    key: &Path,
) {
    // No app runs at login (R22.63): the cube's window is the one there.
    until_logged_in(machine, port, key);
    let shown = cube_ran(
        &as_ada(
            port,
            key,
            &script(FRAMES, Timeout::Start),
            "the cube on the screen",
        ),
        "the cube on the screen",
    );
    assert_eq!(shown.status, 0, "the cube ended on the screen");
    assert!(
        shown.barriers >= FRAMES,
        "each present waited for a barrier: {} for {FRAMES} frames",
        shown.barriers
    );
    // Again, and once its window is drawn, the next workspace shown. The
    // first cube's window gone first, so that the window drawn next is the
    // second's: one still closing had the next workspace shown before the
    // second cube's window opened -- there, shown (2026-12-25).
    first_screen_that(machine, "the first cube's window gone", |picture| {
        below_the_bar(picture, BAR_HEIGHT).share_of(BACKGROUND, 2) > EMPTY
    });
    let running = ssh_as("ada", port, key, &script(COVERED_FRAMES, Timeout::Boot))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("ssh runs; the effect stage checks that it is installed");
    let started = Instant::now();
    first_screen_that(machine, "the cube's window drawn", |picture| {
        below_the_bar(picture, BAR_HEIGHT).share_of(BACKGROUND, 2) < EMPTY
    });
    step_timed("the cube's window drawn", started);
    machine
        .press_together(&["meta_l", "pgdn"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    first_screen_that(machine, "the empty workspace shown", |picture| {
        below_the_bar(picture, BAR_HEIGHT).share_of(BACKGROUND, 2) > EMPTY
    });
    step_timed("the empty workspace shown", started);
    let state = as_ada(
        port,
        key,
        &format!("systemctl --user is-active {CUBE}; true"),
        "the cube's state read",
    );
    step_timed("the cube's state read", started);
    assert_eq!(state.trim(), "active", "the cube runs on while covered");
    // Its window stayed on the workspace left: the screen is empty still.
    let still = machine
        .screen()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        below_the_bar(&still, BAR_HEIGHT).share_of(BACKGROUND, 2) > EMPTY,
        "the cube's window stays on the workspace not shown; the screen is mostly {:?}",
        still.commonest()
    );
    let out = running
        .wait_with_output()
        .expect("the login that runs the cube ends");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let covered = cube_ran(&said, "the cube on a workspace not shown");
    assert_eq!(covered.status, 0, "the cube ended while covered");
    assert!(
        covered.barriers >= COVERED_FRAMES,
        "each present while covered waited for a barrier: {} for {COVERED_FRAMES} frames",
        covered.barriers
    );
    // Covered, it presents no faster than the screen refreshes: its times
    // are held to, though no frame shows it.
    assert!(
        covered.took_ms >= COVERED_FRAMES * PACED_FRAME_MS,
        "the covered cube is paced at the screen's refresh: {COVERED_FRAMES} frames in {} ms",
        covered.took_ms
    );
}
