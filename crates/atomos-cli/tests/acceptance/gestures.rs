// SPDX-License-Identifier: Apache-2.0

//! A touchpad's gestures, through the kernel and libinput to the program
//! under the pointer (roadmap M22.425): the hardware harness's touchpad of
//! up to four fingers, made through the machine's `/dev/uinput` and read by
//! the compositor through libinput as any touchpad is, plays two fingers
//! moved together, a pinch, a hold and a swipe of three and of four fingers
//! (the harness's `gestures` claim).
//!
//! The program that hears them is a GTK 4 one, which makes a swipe, a pinch
//! and a hold object of its pointer as every GTK 4 program does. Started
//! with `WAYLAND_DEBUG=client`, libwayland writes every event it receives to
//! its standard error, which its unit hands to the journal: the oracle is
//! what the program heard, read there. Everywhere it hears the two fingers
//! as scrolling of the fingers' source (`axis_source` 1, `axis`,
//! `axis_stop`) -- libinput's swipes begin at three fingers, and two moved
//! together are its scroll -- the pinch's begin, steps and end, and the
//! hold's begin and end, each of two fingers. The swipes differ by where:
//!
//! - **on the desktop**, the Calculator under the pointer hears none of the
//!   swipes of three and four fingers, which are the desktop's own -- what
//!   the breaker of the compositor's split, a swipe the desktop takes
//!   reaching a client, would show;
//! - **in a kiosk**, whose program has every gesture, a GTK 4 window
//!   hears each swipe, of three and of four fingers, begun and ended: so the
//!   harness's three and four fingers do reach libinput, and the desktop's
//!   silence is the split's, not a touchpad's that never swiped.
//!
//! And a page in a kiosk, pinched, is zoomed by Chromium: its visual
//! viewport's scale grows, which the page shows as its colour.
//!
//! The harness's touch screen and pen (its `drawing` claim, roadmap
//! M22.155) are read the same way: the kiosk's GTK 4 window hears the finger
//! through `wl_touch` and the pen through tablet-v2, its pressure growing as
//! the pen presses harder.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_hardware_harness::claims::drawing::CLAIM as DRAWING;
use atomos_hardware_harness::claims::gestures::CLAIM as GESTURES;
use atomos_palette::BACKGROUND;
use atomos_test_record::{Conclusion, Verdict};
use atomos_testkit::qemu::Machine;
use atomos_testkit::screen::point;

use super::desktop::{CENTRE, SCREEN, as_ada, every_app_stopped, settled};
use super::desktop_apps::activations;
use super::kiosk::on_the_screen;
use super::kiosk_session::OneProgram;
use super::login::handed_as;
use super::pooled::as_root;
use crate::common::fixtures::ROOT_OVER_SSH;

/// The Calculator's identifier, by which a launcher opens it.
const CALCULATOR_APP: &str = "de.ts13.atomos.Calculator";

/// The Calculator's unit.
const CALCULATOR: &str = "app-de.ts13.atomos.Calculator.service";

/// The kiosk's program's unit.
const KIOSK_PROGRAM: &str = "atomos-kiosk-program.service";

/// A GTK 4 window Debian ships with no script beside it, which the
/// makeshift audit would refuse (`gtk-4-examples` carries a Python example):
/// zenity's window of a text, resizable as a kiosk's full screen wants it.
const GTK_WINDOW: &str = "/usr/bin/zenity, --text-info, --filename=/etc/os-release";

/// Where the harness's program is put on the machine: a memory file system,
/// emptied at every boot, as `cargo xtask machine verify` puts it on the laptop.
pub(crate) const PROGRAM: &str = "/run/atomos-hardware-harness/atomos-hardware-harness";

/// The longest a GTK program is waited for to make its gesture objects,
/// in seconds: its start on a loaded build machine.
const STARTED_WITHIN: u32 = 120;

/// What libwayland writes for each event its client receives, after the
/// time and the queue: `interface#id.event(arguments)`.
pub(crate) fn received<'a>(journal: &'a str, interface: &str, event: &str) -> Vec<&'a str> {
    let named = format!("{interface}#");
    let called = format!(".{event}(");
    journal
        .lines()
        .filter(|line| !line.contains(" -> "))
        .filter(|line| line.contains(&named) && line.contains(&called))
        .collect()
}

/// The last argument of an event libwayland wrote, as it wrote it: what
/// follows the last comma of its parentheses, or all they hold.
pub(crate) fn last_argument(line: &str) -> &str {
    let arguments = line
        .split_once('(')
        .map_or(line, |(_, arguments)| arguments)
        .trim_end()
        .trim_end_matches(')');
    arguments
        .rsplit_once(',')
        .map_or(arguments, |(_, last)| last)
        .trim()
}

/// Root's script that waits until the journal's lines of `unit` -- a
/// field of the journal and its value, `_SYSTEMD_UNIT=<unit>` -- hold one
/// that `pattern` (a basic regular expression) matches, every line read
/// from the first as they are written, for at most [`STARTED_WITHIN`]
/// seconds; past it, the script fails with the last of those lines.
pub(crate) fn first_heard(unit: &str, pattern: &str) -> String {
    heard_times(unit, pattern, 1)
}

/// Root's script that waits as [`first_heard`] does until the journal's
/// lines of `unit` hold `times` lines that `pattern` matches.
///
/// What a program heard is read only once its last gesture's line is in
/// the journal: libwayland's record of a GTK program is many lines a
/// frame, a test image's journald hands each to the serial console as it
/// takes it, and the journal can be seconds behind the program -- a
/// desktop machine's journal, read at once after the harness played, held
/// the Calculator's lines only to the scroll's middle (testedtools, round
/// 8 of 2026-12-26).
pub(crate) fn heard_times(unit: &str, pattern: &str, times: u32) -> String {
    format!(
        "[ \"$(timeout {STARTED_WITHIN} journalctl --follow --lines=all --output=cat {unit} \
         | grep --max-count={times} --count '{pattern}')\" = {times} ] \
         || {{ journalctl --output=cat {unit} | tail -n 40; exit 1; }}"
    )
}

/// What libwayland writes as its client acknowledges a configure of its
/// window's surface (xdg-shell's `xdg_surface.ack_configure`): the first
/// is the one before the window's first frame.
pub(crate) const FIRST_CONFIGURED: &str = "xdg_surface#[0-9]*\\.ack_configure(";

/// What libwayland writes as a hold of the fingers ends: the last gesture
/// the Calculator hears, the swipes after it being the desktop's.
const HOLD_ENDED: &str = "zwp_pointer_gesture_hold_v1#[0-9]*\\.end(";

/// What libwayland writes as a swipe ends: the two swipes, of three and
/// four fingers, are the last gestures a kiosk's program hears.
const SWIPE_ENDED: &str = "zwp_pointer_gesture_swipe_v1#[0-9]*\\.end(";

/// What libwayland writes as the pointer enters one of the program's
/// surfaces: the program has the pointer's focus, and hears what the
/// touchpad does.
pub(crate) const ENTERED: &str = "wl_pointer#[0-9]*\\.enter(";

/// The harness's program, a tool of the table's a machine's test runs --
/// built by the effect stage as the programs it runs, and for measuring in
/// a measured run -- put on the machine reached through `port` by root's
/// `root` key.
pub(crate) fn the_harness_put_on(port: u16, root: &Path) {
    let built = atomos_testkit::measured::program("atomos-hardware-harness");
    let program = std::fs::read(&built).unwrap_or_else(|error| {
        panic!(
            "{} cannot be read: {}",
            built.display(),
            atomos_error::said(&error)
        )
    });
    let (put, said) = handed_as(
        "root",
        port,
        root,
        &format!(
            "install -d -m 0700 /run/atomos-hardware-harness && cat > {PROGRAM} && chmod 0700 {PROGRAM}"
        ),
        &program,
    );
    assert!(
        put,
        "the harness's program was not put on the machine: {said}"
    );
}

/// The harness's claim `claim`, one that plays input and records it, run
/// on the machine reached through `port` by root's `root` key, its program
/// put there first: the record it said, said again, everything played --
/// or the kernel's and libinput's words where a device was refused.
pub(crate) fn the_harness_ran(port: u16, root: &Path, claim: &str) -> Conclusion {
    let record = the_harness_said(port, root, claim);
    assert_eq!(
        record.verdict,
        Verdict::Recorded,
        "{claim}: nothing was played -- the kernel's and libinput's words: {:?}",
        record.evidence
    );
    record
}

/// The record the harness's claim `claim` said, run on the machine reached
/// through `port` by root's `root` key, its program put there first, and
/// said again here, whatever its verdict.
pub(crate) fn the_harness_said(port: u16, root: &Path, claim: &str) -> Conclusion {
    the_harness_put_on(port, root);
    let said = as_root(port, root, &format!("{PROGRAM} {claim}"));
    let record: Conclusion = said
        .lines()
        .find_map(|line| atomos_json::from_str(line).ok())
        .unwrap_or_else(|| panic!("the harness said no record:\n{said}"));
    println!("{}", record.line());
    record
}

/// Points at the screen's centre, where the program's window is.
pub(crate) fn pointed_at_the_centre(machine: &Machine) {
    point(
        &mut machine
            .monitor()
            .unwrap_or_else(|error| panic!("QMP: {}", atomos_error::said(&error))),
        CENTRE,
        SCREEN,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// The lines of `journal` that are events of the pointer or of a
/// gesture, said again under `who`'s name.
fn gestures_heard<'a>(journal: &'a str, who: &str) -> Vec<&'a str> {
    let gestures: Vec<&str> = journal
        .lines()
        .filter(|line| {
            (line.contains("wl_pointer#") || line.contains("zwp_pointer_gesture_"))
                && !line.contains(" -> ")
        })
        .collect();
    println!(
        "what {who} heard of the pointer and of gestures:\n{}",
        gestures.join("\n")
    );
    gestures
}

/// What every program under the pointer hears, as the module says: the two
/// fingers' scroll, and the pinch and the hold of two fingers, each begun
/// and ended.
fn scrolled_pinched_and_held(journal: &str, gestures: &[&str]) {
    assert!(
        !received(journal, "wl_pointer", "enter").is_empty(),
        "the pointer never entered the program's surface, so it heard nothing of the touchpad"
    );
    // Two fingers moved together: scrolling, its source the fingers
    // (`wl_pointer.axis_source.finger`, 1), and its stop as they lifted.
    let sources = received(journal, "wl_pointer", "axis_source");
    assert!(
        sources.iter().any(|line| last_argument(line) == "1"),
        "no scroll of the fingers was heard: {sources:?}"
    );
    assert!(
        !received(journal, "wl_pointer", "axis_stop").is_empty(),
        "the fingers' scroll was heard never to stop"
    );
    // The pinch and the hold, each of two fingers, begun and ended, not
    // cancelled; the pinch's steps between.
    for interface in [
        "zwp_pointer_gesture_pinch_v1",
        "zwp_pointer_gesture_hold_v1",
    ] {
        let begun = received(journal, interface, "begin");
        assert!(
            begun.iter().any(|line| last_argument(line) == "2"),
            "{interface}: no begin of two fingers was heard: {gestures:?}"
        );
        let ended = received(journal, interface, "end");
        assert!(
            ended.iter().any(|line| last_argument(line) == "0"),
            "{interface}: no end, not cancelled, was heard: {gestures:?}"
        );
    }
    assert!(
        !received(journal, "zwp_pointer_gesture_pinch_v1", "update").is_empty(),
        "the pinch's steps were not heard: {gestures:?}"
    );
    assert!(
        journal.contains("get_swipe_gesture"),
        "the program made no swipe object, so what it heard of swipes proves nothing"
    );
}

/// The touchpad's gestures, played on the desktop machine reached through
/// `port` with ada's `key` and root's `root` key, heard by the Calculator
/// under the pointer as the module says.
pub(crate) fn a_touchpad_s_gestures_reach_the_program_under_the_pointer(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    // The apps the session started stopped, as every app's drawing is
    // tested, so that the Calculator is alone on the screen; then opened as
    // a launcher opens it, `org.freedesktop.Application.Activate` on its
    // name, which the session bus starts its unit for -- the unit runs it as
    // a `GApplication` service, which, started without a call, shows no
    // window and ends by itself -- with libwayland's record of what it
    // hears; and waited for until it made its hold object, the last of the
    // three GTK makes for a pointer, and until it acknowledged its window's
    // first configure, after which it draws its window's first frame -- so
    // that the screen is looked at once the window can be there, never
    // sooner -- both read from the journal as it is written.
    let _ = every_app_stopped(machine, port, key);
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user set-environment WAYLAND_DEBUG=client && {}; opened=$?; \
             systemctl --user unset-environment WAYLAND_DEBUG; exit $opened",
            activations(&[CALCULATOR_APP])
        ),
        "the Calculator could not be opened",
    );
    let calculator = format!("_SYSTEMD_USER_UNIT={CALCULATOR}");
    let _ = as_root(port, root, &first_heard(&calculator, "get_hold_gesture"));
    let _ = as_root(port, root, &first_heard(&calculator, FIRST_CONFIGURED));
    let shown = settled(machine, "the Calculator's window shown");
    assert!(
        shown.share_of(BACKGROUND, 2) < 0.95,
        "the Calculator drew no window: the screen is mostly {:?}",
        shown.commonest()
    );
    pointed_at_the_centre(machine);
    let _ = as_root(port, root, &first_heard(&calculator, ENTERED));
    let _ = the_harness_ran(port, root, GESTURES);
    // Read once the hold's end is in the journal; a swipe's lines, which
    // the next assertion refuses, would follow it.
    let _ = as_root(port, root, &heard_times(&calculator, HOLD_ENDED, 1));
    let journal = as_root(
        port,
        root,
        &format!("journalctl --output=cat _SYSTEMD_USER_UNIT={CALCULATOR}"),
    );
    let gestures = gestures_heard(&journal, "the Calculator");
    scrolled_pinched_and_held(&journal, &gestures);
    // The swipes of three and four fingers are the desktop's: the program
    // made its swipe object and heard nothing on it.
    assert_eq!(
        received(&journal, "zwp_pointer_gesture_swipe_v1", "begin"),
        Vec::<&str>::new(),
        "a swipe the desktop takes reached the program"
    );
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {CALCULATOR}"),
        "the Calculator could not be stopped",
    );
}

/// The kiosk's file whose program is a GTK 4 window ([`GTK_WINDOW`]), on
/// a graphical display, root reaching it over SSH: one that draws nothing
/// while nobody touches it.
pub(crate) fn a_kiosk_of_a_gtk_window() -> String {
    format!(
        "description: A kiosk of a GTK window\n\
         keyboard: us\n\
         locale: en_US.UTF-8\n\
         packages:\n  - zenity\n  - fonts-dejavu-core\n\
         networks:\n  - network: office\n\
         users:\n  - name: kiosk\n    service: true\n\
         kiosk:\n  user: kiosk\n  command: [{GTK_WINDOW}]\n  display: graphical\n\
         target: installation\n\
         sleep: allowed\n\
         {ROOT_OVER_SSH}"
    )
}

/// The touchpad's gestures, played on the kiosk `kiosk` of a GTK 4
/// window ([`a_kiosk_of_a_gtk_window`]), heard by it as the
/// module says: every swipe among them.
pub(crate) fn every_gesture_reaches_a_kiosk_s_program(kiosk: &OneProgram) {
    // The program started again with libwayland's record of what it hears,
    // from the service manager's environment, which its unit takes as it
    // starts; and waited for until it made its hold object.
    let _ = kiosk.as_root(&format!(
        "systemctl set-environment WAYLAND_DEBUG=client && \
         systemctl restart {KIOSK_PROGRAM}; started=$?; \
         systemctl unset-environment WAYLAND_DEBUG; exit $started"
    ));
    let program = format!("_SYSTEMD_UNIT={KIOSK_PROGRAM}");
    let _ = kiosk.as_root(&first_heard(&program, "get_hold_gesture"));
    // Pointed at once its window is there: the pointer entered it -- at
    // once, or as the window is laid under the still pointer -- before
    // the first gesture, which the window would otherwise miss.
    pointed_at_the_centre(&kiosk.machine);
    let _ = kiosk.as_root(&first_heard(&program, ENTERED));
    let _ = the_harness_ran(kiosk.port, &kiosk.root, GESTURES);
    let _ = kiosk.as_root(&heard_times(&program, SWIPE_ENDED, 2));
    let journal = kiosk.as_root(&format!(
        "journalctl --output=cat _SYSTEMD_UNIT={KIOSK_PROGRAM}"
    ));
    let gestures = gestures_heard(&journal, "the kiosk's program");
    println!(
        "what the kiosk's compositor said:\n{}",
        kiosk.as_root("journalctl --boot --output=cat --unit=atomos-kiosk.service | tail -n 60")
    );
    scrolled_pinched_and_held(&journal, &gestures);
    // Each swipe, of three and of four fingers, begun, stepped and ended
    // not cancelled: the kiosk takes none.
    let begun = received(&journal, "zwp_pointer_gesture_swipe_v1", "begin");
    for fingers in ["3", "4"] {
        assert!(
            begun.iter().any(|line| last_argument(line) == fingers),
            "no swipe of {fingers} fingers was heard: {gestures:?}"
        );
    }
    assert!(
        !received(&journal, "zwp_pointer_gesture_swipe_v1", "update").is_empty(),
        "the swipes' steps were not heard: {gestures:?}"
    );
    let ended = received(&journal, "zwp_pointer_gesture_swipe_v1", "end");
    assert_eq!(
        ended
            .iter()
            .filter(|line| last_argument(line) == "0")
            .count(),
        2,
        "the two swipes did not each end, not cancelled: {gestures:?}"
    );
}

/// What libwayland writes as a tablet's tool leaves its client's surface:
/// the pen taken away, the last the claim `drawing` plays.
const TOOL_LEFT: &str = "zwp_tablet_tool_v2#[0-9]*\\.proximity_out(";

/// The harness's touch screen and pen, played on the kiosk `kiosk` of a
/// GTK 4 window ([`a_kiosk_of_a_gtk_window`]) by the claim `drawing`
/// (roadmap M22.155): the window hears the finger through `wl_touch`,
/// put down, moved and lifted, and the pen through tablet-v2, brought near,
/// its tip put down, moved pressing, lifted and taken away -- a GTK 4
/// program binds a tablet seat, so the pen is no pointer to it.
pub(crate) fn a_kiosk_s_program_is_touched_and_drawn_on(kiosk: &OneProgram) {
    // Started again with libwayland's record of what it hears, as above,
    // and waited for until it asked for the seat's tablets.
    let _ = kiosk.as_root(&format!(
        "systemctl set-environment WAYLAND_DEBUG=client && \
         systemctl restart {KIOSK_PROGRAM}; started=$?; \
         systemctl unset-environment WAYLAND_DEBUG; exit $started"
    ));
    let program = format!("_SYSTEMD_UNIT={KIOSK_PROGRAM}");
    let _ = kiosk.as_root(&first_heard(&program, "get_tablet_seat"));
    let _ = kiosk.as_root(&first_heard(&program, FIRST_CONFIGURED));
    let _ = the_harness_ran(kiosk.port, &kiosk.root, DRAWING);
    let _ = kiosk.as_root(&first_heard(&program, TOOL_LEFT));
    let journal = kiosk.as_root(&format!(
        "journalctl --output=cat _SYSTEMD_UNIT={KIOSK_PROGRAM}"
    ));
    let heard: Vec<&str> = journal
        .lines()
        .filter(|line| !line.contains(" -> "))
        .filter(|line| line.contains("wl_touch#") || line.contains("zwp_tablet_"))
        .collect();
    println!(
        "what the kiosk's compositor said:\n{}",
        kiosk.as_root("journalctl --boot --output=cat --unit=atomos-kiosk.service | tail -n 60")
    );
    for (interface, event) in [
        ("wl_touch", "down"),
        ("wl_touch", "motion"),
        ("wl_touch", "up"),
        ("zwp_tablet_seat_v2", "tablet_added"),
        ("zwp_tablet_seat_v2", "tool_added"),
        ("zwp_tablet_tool_v2", "proximity_in"),
        ("zwp_tablet_tool_v2", "down"),
        ("zwp_tablet_tool_v2", "motion"),
        ("zwp_tablet_tool_v2", "pressure"),
        ("zwp_tablet_tool_v2", "up"),
        ("zwp_tablet_tool_v2", "proximity_out"),
    ] {
        assert!(
            !received(&journal, interface, event).is_empty(),
            "the kiosk's program heard no {interface}.{event}: {heard:#?}"
        );
    }
    // The tool's pressure grew as the pen pressed harder: libwayland writes
    // the last argument of pressure as the number it is.
    let pressures: Vec<u32> = received(&journal, "zwp_tablet_tool_v2", "pressure")
        .iter()
        .filter_map(|line| last_argument(line).parse().ok())
        .collect();
    assert!(
        pressures.windows(2).any(|pair| pair[1] > pair[0]),
        "the pen's pressure did not grow: {pressures:?}"
    );
}

/// The page a kiosk shows, whose colour says whether it is zoomed.
pub(crate) const PINCHED_PAGE: &str = include_str!("../fixtures/kiosk/kiosk-pinched.html");

/// Its colour unzoomed, once its script ran.
const UNZOOMED: [u8; 3] = [0x20, 0x60, 0xa0];

/// Its colour once its visual viewport's scale passed one and a half.
const ZOOMED: [u8; 3] = [0xa0, 0x50, 0x20];

/// The kiosk's file whose page is `page`, on a graphical display, root
/// reaching it over SSH: a page pinched, a page whose pointer is locked.
pub(crate) fn a_kiosk_of_the_page(page: &str) -> String {
    format!(
        "description: A kiosk of a page\n\
         keyboard: us\n\
         locale: en_US.UTF-8\n\
         packages:\n  - chromium\n\
         networks:\n  - network: office\n\
         users:\n  - name: kiosk\n    service: true\n\
         kiosk:\n  user: kiosk\n  url: {page}\n\
         target: installation\n\
         sleep: allowed\n\
         {ROOT_OVER_SSH}"
    )
}

/// The touchpad's gestures, played on the kiosk `kiosk` of
/// [`PINCHED_PAGE`] ([`a_kiosk_of_the_page`]): Chromium, which makes a
/// pinch and a hold object of its pointer and no swipe's, zooms the page
/// as the fingers part, and the page's colour says its scale grew.
pub(crate) fn a_pinch_zooms_a_kiosk_s_page(kiosk: &OneProgram) {
    on_the_screen(&kiosk.machine, UNZOOMED, "the page, unzoomed", "");
    pointed_at_the_centre(&kiosk.machine);
    let _ = the_harness_ran(kiosk.port, &kiosk.root, GESTURES);
    on_the_screen(
        &kiosk.machine,
        ZOOMED,
        "the page, its visual viewport's scale grown by the pinch",
        "",
    );
}
