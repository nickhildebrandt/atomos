// SPDX-License-Identifier: Apache-2.0

//! A clickpad's clicks, through the kernel and libinput to the program
//! under the pointer (roadmap M22.739, REQ-COMPOSITOR-23; the owner's
//! D-20261229-1128): the hardware harness's touchpad, made through the
//! machine's `/dev/uinput` with the buttonpad property and read by the
//! compositor through libinput as any clickpad is, plays the harness's
//! `clicks` claim -- a press in the pad's main area, a press at its lower
//! right, taps of two and of three fingers, a press beside a thumb resting
//! at the lower left, middle and right, a press of two fingers -- each
//! left half a second, then followed by Escape.
//!
//! The programs that hear them are Files, showing a folder of one file,
//! and the Text Editor, each alone under the pointer. Started with `WAYLAND_DEBUG=client`, libwayland
//! writes every event it receives and every request it sends to its
//! standard error, which its unit hands to the journal: the oracle is what
//! the program heard and did, read there. Each hears the buttons
//! libinput's software button areas make of the clicks, in order (the
//! claim's own [`Click::button`]): left, right, right, middle, left,
//! middle, right, left -- the press of two fingers a left one, and a
//! thumb's area giving its button to the finger beside it, as libinput
//! makes them under that method. After each right one it asks for one
//! popup's surface (`xdg_surface.get_popup`) before the next right one,
//! which the compositor configures -- again where GTK repositions it --
//! and does not dismiss, and for none
//! before the first: each right click's context menu opened and shown,
//! and no other click's.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_hardware_harness::claims::clicks::{CLAIM, Click, clicks};
use atomos_palette::BACKGROUND;
use atomos_syscall::uinput::BUTTON_RIGHT;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_machines::qemu::Machine;

use super::app_start::line_parsed;
use super::desktop::{as_ada, every_app_stopped, settled};
use super::desktop_apps::activations;
use super::gestures::{
    ENTERED, FIRST_CONFIGURED, first_heard, heard_times, pointed_at_the_centre, the_harness_ran,
};
use super::pooled::as_root;

/// Files' identifier, by which a launcher opens it.
const FILES: &str = "de.ts13.atomos.Files";

/// The folder Files is asked to show: one file in it, so that Files shows
/// its grid, whose background and items have context menus -- an empty
/// folder shows its status page, which has none.
const CLICKED: &str = "/home/ada/Clicked";

/// The Text Editor's identifier.
const EDITOR: &str = "de.ts13.atomos.TextEditor";

/// What libwayland writes for each button event its client receives.
const BUTTON: &str = "wl_pointer#[0-9]*\\.button(";

/// What libwayland writes as the compositor configures a popup.
const CONFIGURED: &str = "xdg_popup#[0-9]*\\.configure(";

/// A button pressed as the program heard it: the button's code, and --
/// for a right one -- what became of the popups the program made after it,
/// before the next right one it heard.
///
/// A program that falls behind reads several events at once -- the Text
/// Editor under a test machine's software rendering read a right click,
/// its Escape and the next click together -- and maps the menu the right
/// click opened only after them all: so a popup is the last right click's,
/// not the last button's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Pressed {
    button: u32,
    /// The popups' surfaces the program asked for.
    asked: u32,
    /// The popups the compositor configured.
    configured: u32,
    /// The popups the compositor dismissed.
    dismissed: u32,
}

/// What `journal`, a program's lines of libwayland's record, says it heard:
/// the buttons pressed, in order, each right one with the popups after it,
/// and how many popups it asked for before any right click.
fn presses_heard(journal: &str) -> (Vec<Pressed>, u32) {
    let mut pressed: Vec<Pressed> = Vec::new();
    let mut right = None;
    let mut before = 0;
    for line in journal.lines().filter_map(line_parsed) {
        match (line.request, line.interface, line.message) {
            (false, "wl_pointer", "button") => {
                let arguments: Vec<&str> = line.arguments.split(',').map(str::trim).collect();
                if arguments.get(3) == Some(&"1") {
                    let button = arguments
                        .get(2)
                        .and_then(|button| button.parse().ok())
                        .unwrap_or_else(|| {
                            panic!("a button event with no button: ({})", line.arguments)
                        });
                    if button == u32::from(BUTTON_RIGHT) {
                        right = Some(pressed.len());
                    }
                    pressed.push(Pressed {
                        button,
                        asked: 0,
                        configured: 0,
                        dismissed: 0,
                    });
                }
            }
            (true, _, "get_popup") => match right.and_then(|index| pressed.get_mut(index)) {
                Some(menu) => menu.asked += 1,
                None => before += 1,
            },
            (false, "xdg_popup", "configure") => {
                if let Some(menu) = right.and_then(|index| pressed.get_mut(index)) {
                    menu.configured += 1;
                }
            }
            (false, "xdg_popup", "popup_done") => {
                if let Some(menu) = right.and_then(|index| pressed.get_mut(index)) {
                    menu.dismissed += 1;
                }
            }
            _ => {}
        }
    }
    (pressed, before)
}

/// The app `identifier`, opened on the desktop machine reached through
/// `port` with ada's `key` and root's `root` key by ada's script `opening`
/// -- as a launcher or a file manager opens it --, alone and under the
/// pointer, hears the harness's clicks as the module says.
fn heard_by(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    identifier: &str,
    opening: &str,
) {
    let unit = atomos_peer::unit::app_unit(identifier);
    // Every app stopped, so that the app is alone on the screen; opened
    // with libwayland's record of what it hears, and waited for until its
    // window's first configure is acknowledged, then pointed at.
    let _ = every_app_stopped(machine, port, key);
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user set-environment WAYLAND_DEBUG=client && {opening}; opened=$?; \
             systemctl --user unset-environment WAYLAND_DEBUG; exit $opened"
        ),
        &format!("{identifier} could not be opened"),
    );
    let field = format!("_SYSTEMD_USER_UNIT={unit}");
    let _ = as_root(port, root, &first_heard(&field, FIRST_CONFIGURED));
    let shown = settled(machine, &format!("{identifier}'s window shown"));
    assert!(
        shown.share_of(BACKGROUND, 2) < 0.95,
        "{identifier} drew no window: the screen is mostly {:?}",
        shown.commonest()
    );
    pointed_at_the_centre(machine);
    let _ = as_root(port, root, &first_heard(&field, ENTERED));
    let asked: Vec<Click> = clicks();
    let _ = the_harness_ran(port, root, CLAIM);
    // Read once every press's release is in the journal: two button
    // events a click.
    let events = u32::try_from(asked.len() * 2).unwrap_or(u32::MAX);
    let _ = as_root(port, root, &heard_times(&field, BUTTON, events));
    // And once the menu of every right click is configured, which a
    // program that fell behind maps after the clicks after it.
    let rights = asked
        .iter()
        .filter(|click| click.button == BUTTON_RIGHT)
        .count();
    let menus = u32::try_from(rights).unwrap_or(u32::MAX);
    let _ = as_root(port, root, &heard_times(&field, CONFIGURED, menus));
    let journal = as_root(port, root, &format!("journalctl --output=cat {field}"));
    let (heard, before) = presses_heard(&journal);
    println!("what {identifier} heard of the buttons: {heard:?}");
    assert_eq!(
        heard.iter().map(|press| press.button).collect::<Vec<_>>(),
        asked
            .iter()
            .map(|click| u32::from(click.button))
            .collect::<Vec<_>>(),
        "{identifier} did not hear the buttons libinput's button areas make of the clicks {:?}",
        asked.iter().map(|click| click.name).collect::<Vec<_>>()
    );
    assert_eq!(
        before, 0,
        "{identifier} made a popup before any right click"
    );
    for (press, click) in heard.iter().zip(&asked) {
        if press.button == u32::from(BUTTON_RIGHT) {
            // Configured once at least: GTK may reposition a menu it has
            // measured, which the compositor configures again.
            assert!(
                press.asked == 1 && press.configured >= 1 && press.dismissed == 0,
                "{identifier}'s context menu on the {} was not made once, shown and kept \
                 until Escape: {press:?}",
                click.name
            );
        }
    }
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {unit}"),
        &format!("{identifier} could not be stopped"),
    );
}

/// The harness's clicks, played on the desktop machine reached through
/// `port` with ada's `key` and root's `root` key, heard by Files and by the
/// Text Editor as the module says.
pub(crate) fn a_clickpad_s_clicks_reach_files_and_the_text_editor(
    machine: &Machine,
    port: u16,
    keys: (&Path, &Path),
) {
    // Files asked by its name to show a folder of one file, as a launcher
    // asks it to open one.
    let folder = format!(
        "mkdir -p {CLICKED} && printf 'clicked\\n' > {CLICKED}/note.txt && \
         busctl --user --timeout={} call {FILES} {} org.freedesktop.Application Open \
         'asa{{sv}}' 1 file://{CLICKED} 0",
        Timeout::Start.duration().as_secs(),
        atomos_activation::object_path(FILES)
    );
    heard_by(machine, port, keys, FILES, &folder);
    heard_by(machine, port, keys, EDITOR, &activations(&[EDITOR]));
}

#[cfg(test)]
mod tests {
    use super::{Pressed, presses_heard};

    /// Verifies: M22.739. Technique: partition. Oracle: libwayland's
    /// `wl_closure_print` lines.
    ///
    /// The presses are read off libwayland's record in order, a release
    /// and a request of another kind left out; a popup asked, configured
    /// or dismissed counts to the last right press -- also after a left
    /// press that followed it, as a program behind maps it -- and one
    /// before any right press is counted apart.
    #[test]
    fn the_presses_heard_are_read_with_the_popups_after_them() {
        let journal = "\
[ 10.000] {Default Queue} wl_pointer#20.enter(5, wl_surface#30, 100.0, 100.0)
[ 10.100] {Default Queue}  -> xdg_surface#38.get_popup(new id xdg_popup#39, xdg_surface#31, xdg_positioner#37)
[ 10.500] {Default Queue} xdg_popup#39.popup_done()
[ 11.000] {Default Queue} wl_pointer#20.button(6, 1100, 273, 1)
[ 11.001] {Default Queue}  -> xdg_surface#41.get_popup(new id xdg_popup#42, xdg_surface#31, xdg_positioner#40)
[ 11.010] {Default Queue} xdg_popup#42.configure(10, 10, 200, 300)
[ 11.100] {Default Queue} wl_pointer#20.button(7, 1200, 273, 0)
[ 12.000] {Default Queue} wl_pointer#20.button(8, 2000, 273, 1)
[ 12.001] {Default Queue}  -> wl_surface#30.commit()
[ 12.100] {Default Queue} wl_pointer#20.button(9, 2100, 273, 0)
[ 12.200] {Default Queue} wl_pointer#20.button(10, 2200, 272, 1)
[ 12.300] {Default Queue}  -> xdg_surface#43.get_popup(new id xdg_popup#44, xdg_surface#31, xdg_positioner#45)
[ 12.310] {Default Queue} xdg_popup#44.configure(10, 10, 200, 300)
[ 12.320] {Default Queue} xdg_popup#44.popup_done()
";
        let menu = |button, (asked, configured, dismissed)| Pressed {
            button,
            asked,
            configured,
            dismissed,
        };
        assert_eq!(
            presses_heard(journal),
            (
                vec![
                    menu(273, (1, 1, 0)),
                    menu(273, (1, 1, 1)),
                    menu(272, (0, 0, 0)),
                ],
                1
            )
        );
    }
}
