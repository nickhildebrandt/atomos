// SPDX-License-Identifier: Apache-2.0

//! The Settings on a machine with a desktop session, as its person finds them
//! (roadmap M22.75, decision 0241): the machine's sound card, found by the
//! person's own PipeWire session and its session manager, is the output and the
//! input the Settings' Sound page shows -- read over PipeWire's `PulseAudio`
//! server by the Settings' own client -- and the screen is held to its
//! reference picture.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_palette::BACKGROUND;
use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::desktop::{SLACK, as_ada, every_app_stopped, kept_picture, look_at, settled};
use super::login::logged_in;
use super::pooled::line_followed_as;

/// The Settings' unit in the person's session.
fn settings_unit() -> String {
    atomos_peer::unit::app_unit("de.ts13.atomos.SystemSettings")
}

/// A launch of the Settings with `panel` on its command line, run in the
/// person's service manager and waited for, what it says handed back.
fn launched(panel: &str) -> String {
    format!("systemd-run --user --quiet --wait --pipe atomos-system-settings {panel}")
}

/// What WirePlumber names the machine's sound card, a PC's chipset audio:
/// the word its every node of it begins with.
const CARD: &str = "Built-in Audio";

/// The reference picture of the Sound page, from the crate.
const REFERENCE: &str = "tests/golden/desktop/atomos-system-settings-sound.ppm.gz";

/// The person's sound server lists the machine's card -- WirePlumber's
/// word, `wpctl status`, read back whole -- and the Settings, asked for
/// their Sound page as a second launch asks them, show it: the screen,
/// once still, is held to the page's reference picture, the card's name
/// among what it shows. The Power page is asked for first, and is no
/// Sound page, so that the Sound page held to its picture is the one the
/// command line asked for, not the one the window opened at. Every app is
/// stopped before, as the steps before may leave them, and the Settings
/// after.
pub(crate) fn the_settings_show_the_sound_card(machine: &Machine, port: u16, key: &Path) {
    let before = every_app_stopped(machine, port, key);
    // PipeWire's own word of the card: `pw-mon` says each of the graph's
    // objects as the server announces it -- those there already as it
    // starts, then each one added -- and the card's device carries the
    // name WirePlumber gives it. Line by line, not as its C library
    // buffers a pipe.
    let monitored = line_followed_as(
        ("ada", port, key),
        "stdbuf -oL pw-mon -N",
        ("the machine's card", Timeout::Start.duration()),
        |line| line.contains(CARD),
    );
    println!("PipeWire's word of the card: {monitored}");
    let (_, listed) = logged_in(port, key, "wpctl status");
    assert!(
        listed.contains(CARD),
        "PipeWire announced the card, and WirePlumber lists none:\n{listed}\n{}",
        tail(&plain(&machine.said()))
    );
    println!("the person's sound server:\n{listed}");
    as_ada(
        port,
        key,
        &format!("systemctl --user start '{}'", settings_unit()),
        "the Settings could not be started",
    );
    let deadline = Instant::now() + Timeout::Boot.duration();
    loop {
        let shown = settled(machine, "the Settings");
        if shown != before && shown.share_of(BACKGROUND, 2) < 0.95 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the Settings drew no window\n{}",
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the Settings' window drawn, the screen settled again every second until it is not the background; the event it should wait on instead: the display's updates as QEMU sends them -- the framebuffer updates a VNC client of the machine's display is told -- each picture checked as it comes"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
    // A second launch hands its command line to the Settings running, which
    // show the panel it names, as the shell's quick settings open one: in
    // the person's service manager, whose environment names the kit's
    // schemas (`GSETTINGS_SCHEMA_DIR`), which every launch opens before it
    // hands its command line on (the kit's `program::application`). A login
    // by ssh has no such environment, and a launch from it says the schema
    // is not installed.
    let reference = Path::new(env!("CARGO_MANIFEST_DIR")).join(REFERENCE);
    as_ada(
        port,
        key,
        &launched("power"),
        "the Settings could not be asked for their Power page",
    );
    let power = settled(machine, "the Power page");
    as_ada(
        port,
        key,
        &launched("sound"),
        "the Settings could not be asked for their Sound page",
    );
    let shown = settled(machine, "the Sound page");
    let unlike = power.differing(&shown, SLACK);
    println!("the Power page: {unlike:?} pixel(s) differ from the Sound page");
    assert_ne!(
        unlike,
        Some(0),
        "asked for their Power page, the Settings showed the Sound page: the second \
         launch's command line was not handed over"
    );
    let kept = kept_picture("sound", &shown);
    let held =
        atomos_testkit::screen::held_to(&super::desktop::timeless(&shown), &reference, SLACK)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    println!("the Sound page: {held}");
    assert!(
        held.holds(),
        "the Sound page is drawn other than {}: {held}; {}",
        reference.display(),
        look_at(&kept)
    );
    as_ada(
        port,
        key,
        &format!("systemctl --user stop '{}'", settings_unit()),
        "the Settings could not be stopped",
    );
}
