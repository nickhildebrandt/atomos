// SPDX-License-Identifier: GPL-3.0-or-later

//! Modal dialogs attached to their parent in a headless session, driven by
//! test clients over xdg-dialog as GTK marks its dialogs, and by the
//! person's pointer and keys: held to Mutter 51's and gnome-shell 51's
//! behaviour with `attach-modal-dialogs`, gnome-shell's default -- centred
//! on the parent and moved with it, a move of the dialog moving both,
//! minimised, raised and put on a workspace together, the parent darkened,
//! shown activated and handing the focus on -- and a dialog a window of its
//! own again once unset modal or once its parent goes.

mod common;

use atomos_compositor::desktop::{Ground, place};
use atomos_wayland::compositor::COMPOSITOR_VERSION;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland_protocols::xdg_dialog::client::xdg_dialog_v1::XdgDialogV1;
use atomos_wayland_protocols::xdg_dialog::client::xdg_wm_dialog_v1::XdgWmDialogV1;
use atomos_wayland_protocols::xdg_shell::client::xdg_toplevel::ResizeEdge;
use atomos_wayland_protocols::xdg_shell::client::xdg_wm_base;
use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel;
use atomos_wayland_server::Resource as _;
use proptest::prelude::*;
use wayland_client::Proxy as _;
use wayland_client::protocol::{wl_compositor, wl_surface};

use common::desktop::{active, held, server_id, settled};
use common::world::{Window, World, last_configure};

/// The kernel's key and button numbers the tests press.
const KEY_LEFTMETA: u32 = 125;
const BTN_LEFT: u32 = 0x110;

/// The windows' colours, ARGB.
const RED: u32 = 0xffff_0000;
const GREEN: u32 = 0xff00_ff00;
const BLUE: u32 = 0xff00_00ff;

/// A session with a seat, so that the pointer and keys reach it.
fn dialog_world(width: u32, height: u32) -> World {
    let mut world = World::sized(width, height, 60_000);
    let _seat = world.seat();
    world.told.take_heard();
    world
}

/// A window of `width` x `height` shown as a modal dialog of `parent`, as
/// GTK shows one: its parent set and marked modal before its first
/// commit, then drawn. Its dialog object with it, and what its first
/// configure told it it may ask (`wm_capabilities`).
fn modal_dialog_told(
    world: &mut World,
    parent: &Window,
    width: i32,
    height: i32,
) -> (Window, XdgDialogV1, Vec<u32>) {
    let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", COMPOSITOR_VERSION);
    let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
    let dialogs: XdgWmDialogV1 = world.bind("xdg_wm_dialog_v1", 1);
    let handle = world.handle();
    let surface = compositor.create_surface(&handle, ());
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let toplevel = xdg_surface.get_toplevel(&handle, ());
    toplevel.set_parent(Some(&parent.toplevel));
    let dialog = dialogs.get_xdg_dialog(&toplevel, &handle, ());
    dialog.set_modal();
    world.told.capabilities.clear();
    surface.commit();
    world.until(|told| told.configure.is_some(), "the first configure");
    let capabilities = world.told.capabilities.clone();
    let serial = world.told.configure.take().expect("a serial");
    xdg_surface.ack_configure(serial);
    let window = Window {
        surface,
        xdg_surface,
        toplevel,
    };
    world.show(&window.surface, width, height, GREEN);
    (window, dialog, capabilities)
}

/// A window of `width` x `height` shown as a modal dialog of `parent`, as
/// GTK shows one ([`modal_dialog_told`]), and its dialog object.
fn modal_dialog_of(
    world: &mut World,
    parent: &Window,
    width: i32,
    height: i32,
) -> (Window, XdgDialogV1) {
    let (window, dialog, _capabilities) = modal_dialog_told(world, parent, width, height);
    (window, dialog)
}

/// Where the window of `window` is: the corner of its window geometry,
/// its buffer's as the tests draw it.
fn corner_of(world: &World, window: &Window) -> Point<Logical> {
    held(world, window).location.expect("the window placed")
}

/// The window the pointer is on at `from` dragged by `by` with Super held,
/// as the person moves a window wherever they grab it.
fn super_drag(world: &mut World, from: (f64, f64), by: (f64, f64)) {
    world.point(from.0, from.1);
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(from.0 + by.0, from.1 + by.1);
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
    world.pump();
}

/// Whether the compositor last told the window of `window` it is
/// activated.
fn activated_told(world: &World, window: &Window) -> bool {
    let mut activated = false;
    held(world, window).toplevel.with_pending(|pending| {
        activated = pending.states.contains(&xdg_toplevel::State::Activated);
    });
    activated
}

/// Verifies: M22.7 (attached modal dialogs, D-27 ended). Technique: a
/// protocol-driven session. Oracle: Mutter 51's `constrain_modal_dialog`
/// (centred on the parent both ways) and `maybe_move_attached_window` (put
/// there again whenever the parent moves).
#[test]
fn a_modal_dialog_is_centred_on_its_parent_and_follows_its_move() {
    let mut world = dialog_world(320, 240);
    let parent = world.shown(200, 160, RED);
    assert_eq!(corner_of(&world, &parent), Point::new(60, 40));
    let (dialog, _object) = modal_dialog_of(&mut world, &parent, 100, 60);
    assert_eq!(
        held(&world, &dialog).attached_to,
        Some(server_id(&world, &parent))
    );
    // Centred across and down, not a third down as a dialog of its own.
    assert_eq!(corner_of(&world, &dialog), Point::new(110, 90));
    // The parent dragged by a corner the dialog leaves free: the dialog
    // with it.
    super_drag(&mut world, (70.0, 50.0), (-30.0, 20.0));
    assert_eq!(corner_of(&world, &parent), Point::new(30, 60));
    assert_eq!(corner_of(&world, &dialog), Point::new(80, 110));
    // The parent resized by its client: centred on it again.
    world.show(&parent.surface, 160, 120, RED);
    assert_eq!(corner_of(&world, &dialog), Point::new(60, 90));
    // The dialog's own size changed: centred again.
    world.show(&dialog.surface, 60, 40, GREEN);
    assert_eq!(corner_of(&world, &dialog), Point::new(80, 100));
}

/// Verifies: M22.7. Technique: a protocol-driven session. Oracle: Mutter
/// 51's `get_first_freefloating_window`: a move of an attached dialog is
/// its parent's, and the dialog never leaves it.
#[test]
fn a_move_of_the_dialog_moves_its_parent_and_never_it_alone() {
    let mut world = dialog_world(320, 240);
    let parent = world.shown(200, 160, RED);
    let (dialog, _object) = modal_dialog_of(&mut world, &parent, 100, 60);
    // Grabbed on the dialog: both move, the dialog where it was on its
    // parent.
    super_drag(&mut world, (150.0, 110.0), (20.0, 10.0));
    assert_eq!(corner_of(&world, &parent), Point::new(80, 50));
    assert_eq!(corner_of(&world, &dialog), Point::new(130, 100));
    // The dialog's client asks to move it, for a press on it: the same.
    world.point(150.0, 110.0);
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press told");
    let seat: wayland_client::protocol::wl_seat::WlSeat = world.bind("wl_seat", 1);
    dialog.toplevel.move_(&seat, serial);
    world.pump();
    world.point(140.0, 100.0);
    world.button(BTN_LEFT, false);
    world.pump();
    assert_eq!(corner_of(&world, &parent), Point::new(70, 40));
    assert_eq!(corner_of(&world, &dialog), Point::new(120, 90));
}

/// Verifies: M22.7. Technique: a protocol-driven session. Oracle: Mutter
/// 51's `meta-window-drag.c`, which doubles the pointer's motion in a
/// resize of an attached dialog, as it stays centred on its parent.
#[test]
fn a_resize_of_the_dialog_grows_it_on_both_sides() {
    let mut world = dialog_world(320, 240);
    let parent = world.shown(200, 160, RED);
    let (dialog, _object) = modal_dialog_of(&mut world, &parent, 100, 60);
    assert_eq!(corner_of(&world, &dialog), Point::new(110, 90));
    // Its right edge grabbed, as its client asks for a press on it, and
    // the pointer moved ten to the right.
    let edge = (209.0, 120.0);
    world.point(edge.0, edge.1);
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press told");
    let seat: wayland_client::protocol::wl_seat::WlSeat = world.bind("wl_seat", 1);
    dialog.toplevel.resize(&seat, serial, ResizeEdge::Right);
    world.pump();
    world.point(edge.0 + 10.0, edge.1);
    world.pump();
    world.button(BTN_LEFT, false);
    world.pump();
    let (width, height, _) = last_configure(&world);
    assert_eq!((width, height), (120, 60), "twice the motion");
    // Drawn at that size: centred on its parent still.
    world.show(&dialog.surface, 120, 60, GREEN);
    assert_eq!(corner_of(&world, &dialog), Point::new(100, 90));
}

/// The window of `window` maximised by its client, and drawn at the size
/// the compositor asked, the configure answered.
fn maximised(world: &mut World, window: &Window, pixel: u32) {
    let before = world.told.toplevel.len();
    window.toplevel.set_maximized();
    world.until(|told| told.toplevel.len() > before, "a configure");
    let (width, height, _) = last_configure(world);
    assert_eq!((width, height), (320, 240), "the whole work area");
    let serial = world.told.configure.take().expect("a configure to answer");
    window.xdg_surface.ack_configure(serial);
    world.show(&window.surface, width, height, pixel);
}

/// Verifies: M22.7. Technique: a protocol-driven session. Oracle: Mutter
/// 51's `constrain_modal_dialog`, applied whenever the parent's place
/// changes, however it changes; `meta_window_should_attach_to_parent` and
/// `meta_window_recalc_features`, under which a window laid out is no
/// attached dialog.
#[test]
fn a_dialog_follows_its_parent_maximised_and_a_window_laid_out_is_not_attached() {
    let mut world = dialog_world(320, 240);
    let parent = world.shown(200, 160, RED);
    super_drag(&mut world, (70.0, 50.0), (-30.0, 20.0));
    let (dialog, _object) = modal_dialog_of(&mut world, &parent, 100, 60);
    assert_eq!(corner_of(&world, &dialog), Point::new(80, 110));
    // The parent maximised and drawn at the size it was asked: the dialog
    // centred on the whole work area.
    maximised(&mut world, &parent, RED);
    assert_eq!(corner_of(&world, &parent), Point::new(0, 0));
    assert_eq!(corner_of(&world, &dialog), Point::new(110, 90));
    // A window maximised first and then marked modal is left as it is.
    let other = world.shown(100, 80, BLUE);
    maximised(&mut world, &other, BLUE);
    assert_eq!(corner_of(&world, &other), Point::new(0, 0));
    let dialogs: XdgWmDialogV1 = world.bind("xdg_wm_dialog_v1", 1);
    let object = dialogs.get_xdg_dialog(&other.toplevel, &world.handle(), ());
    other.toplevel.set_parent(Some(&parent.toplevel));
    object.set_modal();
    world.pump();
    assert_eq!(held(&world, &other).attached_to, None);
    assert_eq!(corner_of(&world, &other), Point::new(0, 0));
}

/// Verifies: M22.7. Technique: a protocol-driven session. Oracle: Mutter
/// 51's stack, which raises a window with its transients above it in the
/// order they stood, and `window_state_on_map`, under which a new window of
/// the focused client takes the focus.
#[test]
fn two_dialogs_of_one_window_keep_their_order_as_it_is_raised() {
    let mut world = dialog_world(320, 240);
    let parent = world.shown(200, 160, RED);
    let (first, _first_object) = modal_dialog_of(&mut world, &parent, 100, 60);
    let (second, _second_object) = modal_dialog_of(&mut world, &parent, 80, 40);
    // The second, a dialog of the window shown focused with the first,
    // takes the focus as it shows, and is stacked above the first.
    assert_eq!(
        active(&world),
        Some(server_id(&world, &second).protocol_id())
    );
    let other = world.shown(100, 80, BLUE);
    let order = |world: &World| -> Vec<u32> {
        world
            .session
            .desktop()
            .windows()
            .iter()
            .map(|window| window.toplevel.wl_surface().id().protocol_id())
            .collect()
    };
    let ids =
        [&parent, &first, &second, &other].map(|window| server_id(&world, window).protocol_id());
    assert_eq!(order(&world), ids);
    // The parent clicked: raised with both, in their order, the topmost
    // focused.
    world.point(65.0, 45.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.pump();
    assert_eq!(order(&world), [ids[3], ids[0], ids[1], ids[2]]);
    assert_eq!(active(&world), Some(ids[2]));
}

/// Verifies: M22.7. Technique: a protocol-driven session. Oracle: Mutter
/// 51: a transient hidden while an ancestor is minimised
/// (`ancestor_is_minimized`), no minimise, maximise or full screen for a
/// window that is no normal one (`meta_window_recalc_features`), and the
/// ancestors shown again with it (`unminimize_window_and_all_transient_parents`).
#[test]
fn minimising_takes_the_dialog_with_its_parent_and_the_dialog_alone_is_never_laid_out() {
    let mut world = dialog_world(320, 240);
    let parent = world.shown(200, 160, RED);
    let (dialog, _object) = modal_dialog_of(&mut world, &parent, 100, 60);
    let dialog_place = corner_of(&world, &dialog);
    // Asked of the dialog alone: nothing.
    dialog.toplevel.set_minimized();
    dialog.toplevel.set_maximized();
    dialog.toplevel.set_fullscreen(None);
    world.pump();
    let kept = held(&world, &dialog);
    assert!(!kept.minimised && !kept.fullscreen);
    assert_eq!(corner_of(&world, &dialog), dialog_place);
    // The parent minimised: both hidden, the focus gone from the dialog.
    parent.toplevel.set_minimized();
    world.pump();
    assert!(held(&world, &parent).minimised);
    assert!(held(&world, &dialog).minimised);
    assert_eq!(active(&world), None);
    // The parent activated: both shown, the dialog focused.
    let parent_id = server_id(&world, &parent);
    world.session.desktop_mut().focus(&parent_id, Ground::Input);
    world.pump();
    assert!(!held(&world, &parent).minimised);
    assert!(!held(&world, &dialog).minimised);
    assert_eq!(
        active(&world),
        Some(server_id(&world, &dialog).protocol_id())
    );
}

/// Verifies: M22.7. Technique: a protocol-driven session. Oracle: Mutter
/// 51's `meta_window_change_workspace`, which carries a window's transients
/// and ancestors with it, and its stack's constraint of a transient above
/// its parent.
#[test]
fn a_workspace_change_and_a_raise_take_both() {
    let mut world = dialog_world(320, 240);
    let parent = world.shown(200, 160, RED);
    let (dialog, _object) = modal_dialog_of(&mut world, &parent, 100, 60);
    let other = world.shown(100, 80, BLUE);
    // The other window above both; the parent raised by a click on it: the
    // dialog raised above it, and focused.
    let order = |world: &World| -> Vec<u32> {
        world
            .session
            .desktop()
            .windows()
            .iter()
            .map(|window| window.toplevel.wl_surface().id().protocol_id())
            .collect()
    };
    let ids = [&parent, &dialog, &other].map(|window| server_id(&world, window).protocol_id());
    assert_eq!(order(&world), ids);
    world.point(65.0, 45.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.pump();
    assert_eq!(order(&world), [ids[2], ids[0], ids[1]]);
    assert_eq!(active(&world), Some(ids[1]));
    // The dialog moved to another workspace takes its parent along.
    let number = held(&world, &dialog).number;
    world
        .session
        .desktop_mut()
        .move_window_to_workspace(number, 1)
        .expect("the second workspace");
    assert_eq!(held(&world, &parent).workspace, 1);
    assert_eq!(held(&world, &dialog).workspace, 1);
    assert_eq!(held(&world, &other).workspace, 0);
    // And the parent moved back, the dialog with it.
    let number = held(&world, &parent).number;
    world
        .session
        .desktop_mut()
        .move_window_to_workspace(number, 0)
        .expect("the first workspace");
    assert_eq!(held(&world, &dialog).workspace, 0);
}

/// Verifies: M22.7. Technique: a protocol-driven session and the screen
/// read back. Oracle: gnome-shell 51's `WindowDimmer` (the parent of an
/// attached dialog at a brightness of -0.3), Mutter 51's
/// `should_propagate_focus_appearance` (the parent shown focused while its
/// dialog is) and `get_modal_transient` (the focus handed to the dialog).
#[test]
fn the_parent_is_darkened_shown_activated_and_hands_the_focus_to_its_dialog() {
    let mut world = dialog_world(320, 240);
    let parent = world.shown(200, 160, RED);
    settled(&mut world);
    assert_eq!(world.pixel(65, 45), [0xff, 0, 0, 0xff]);
    let (dialog, object) = modal_dialog_of(&mut world, &parent, 100, 60);
    settled(&mut world);
    // Red under a third of black, the dialog itself not darkened.
    let [red, green, blue, _] = world.pixel(65, 45);
    assert!(
        (178..=179).contains(&red) && green == 0 && blue == 0,
        "{red} {green} {blue}"
    );
    assert_eq!(world.pixel(160, 120), [0, 0xff, 0, 0xff]);
    // The dialog of the focused window's client took the focus as it
    // showed; the parent is still told it is activated.
    let dialog_id = server_id(&world, &dialog).protocol_id();
    assert_eq!(active(&world), Some(dialog_id));
    assert!(activated_told(&world, &parent));
    assert!(activated_told(&world, &dialog));
    // Another window focused: neither is; the parent focused: the dialog.
    let other = world.shown(60, 40, BLUE);
    assert!(!activated_told(&world, &parent) && !activated_told(&world, &dialog));
    let parent_id = server_id(&world, &parent);
    world.session.desktop_mut().focus(&parent_id, Ground::Input);
    world.pump();
    assert_eq!(active(&world), Some(dialog_id));
    assert!(activated_told(&world, &parent) && !activated_told(&world, &other));
    // Unset modal: the parent is bright again, and no longer activated.
    object.unset_modal();
    world.pump();
    settled(&mut world);
    assert_eq!(world.pixel(65, 45), [0xff, 0, 0, 0xff]);
    assert!(!activated_told(&world, &parent) && activated_told(&world, &dialog));
}

/// Verifies: M22.7 (a dialog unset modal is a window of its own again).
/// Technique: a protocol-driven session. Oracle: Mutter 51, where a window
/// whose type changes from modal to normal stays where it stands and no
/// longer follows.
#[test]
fn a_dialog_unset_modal_stays_where_it_stands_and_no_longer_follows() {
    let mut world = dialog_world(320, 240);
    let parent = world.shown(200, 160, RED);
    let (dialog, object) = modal_dialog_of(&mut world, &parent, 100, 60);
    object.unset_modal();
    world.pump();
    assert_eq!(held(&world, &dialog).attached_to, None);
    assert_eq!(corner_of(&world, &dialog), Point::new(110, 90));
    super_drag(&mut world, (70.0, 50.0), (-30.0, 20.0));
    assert_eq!(corner_of(&world, &parent), Point::new(30, 60));
    assert_eq!(corner_of(&world, &dialog), Point::new(110, 90));
    // Modal again: attached again, where its parent now is.
    object.set_modal();
    world.pump();
    assert_eq!(corner_of(&world, &dialog), Point::new(80, 110));
    // Its object gone: the hint with it, as the protocol asks.
    object.destroy();
    world.pump();
    assert_eq!(held(&world, &dialog).attached_to, None);
}

/// Verifies: M22.7. Technique: a protocol-driven session, in GTK's order
/// of requests. Oracle: Mutter 51's `meta_window_recalc_features`, which
/// gives a modal dialog no maximise, full screen or minimise, and
/// xdg-shell's `wm_capabilities`, told before the first configure and
/// again whenever they change.
#[test]
fn an_attached_dialog_is_told_it_may_not_maximise_go_full_screen_or_minimise() {
    let mut world = dialog_world(320, 240);
    let parent = world.shown(200, 160, RED);
    let offered = world.told.capabilities.clone();
    // `xdg_toplevel.wm_capabilities`' maximize, fullscreen and minimize.
    let withheld = [2, 3, 4];
    for capability in withheld {
        assert!(offered.contains(&capability), "{offered:?}");
    }
    let (_dialog, object, told) = modal_dialog_told(&mut world, &parent, 100, 60);
    let kept: Vec<u32> = offered
        .iter()
        .copied()
        .filter(|capability| !withheld.contains(capability))
        .collect();
    assert_eq!(told, kept, "told before its first configure");
    // Unset modal, a window of its own: told it may ask them all again.
    object.unset_modal();
    world.pump();
    assert_eq!(world.told.capabilities, offered);
}

/// Verifies: M22.7. Technique: a protocol-driven session. Oracle: the
/// brief's rule -- a dialog unset modal is a window of its own again --
/// and the desktop's, which hides a window with its minimised parent only
/// while it is attached: shown at once, where it stands. This departs from
/// Mutter 51.1, whose `meta_window_showing_on_its_workspace` hides every
/// transient while an ancestor is minimised (`ancestor_is_minimized`), a
/// modal one or not, until the parent is shown again (D-27).
#[test]
fn a_dialog_unset_modal_while_its_parent_is_minimised_is_not_left_hidden() {
    let mut world = dialog_world(320, 240);
    let parent = world.shown(200, 160, RED);
    let (dialog, object) = modal_dialog_of(&mut world, &parent, 100, 60);
    parent.toplevel.set_minimized();
    world.pump();
    assert!(held(&world, &dialog).minimised);
    object.unset_modal();
    world.pump();
    assert_eq!(held(&world, &dialog).attached_to, None);
    assert!(
        !held(&world, &dialog).minimised,
        "shown, a window of its own"
    );
    assert!(held(&world, &parent).minimised);
    // The parent shown again: both show, the dialog where it stood.
    let parent_id = server_id(&world, &parent);
    world.session.desktop_mut().focus(&parent_id, Ground::Input);
    world.pump();
    assert!(!held(&world, &parent).minimised);
    assert!(!held(&world, &dialog).minimised);
    assert_eq!(corner_of(&world, &dialog), Point::new(110, 90));
}

/// Verifies: M22.7. Technique: a protocol-driven session. Oracle: Mutter
/// 51's `meta_window_should_attach_to_parent`, read again as a window's
/// transient parent changes: a dialog given another parent shown is
/// attached to that one, centred on it, and the first is no longer
/// blocked.
#[test]
fn a_dialog_given_another_parent_is_attached_to_that_one() {
    let mut world = dialog_world(320, 240);
    let first = world.shown(200, 160, RED);
    let second = world.shown(120, 100, BLUE);
    let grab = corner_of(&world, &second);
    super_drag(
        &mut world,
        (f64::from(grab.x) + 5.0, f64::from(grab.y) + 5.0),
        (40.0, 30.0),
    );
    let (dialog, _object) = modal_dialog_of(&mut world, &first, 60, 40);
    assert_eq!(
        held(&world, &dialog).attached_to,
        Some(server_id(&world, &first))
    );
    let on_first = corner_of(&world, &dialog);
    dialog.toplevel.set_parent(Some(&second.toplevel));
    world.pump();
    assert_eq!(
        held(&world, &dialog).attached_to,
        Some(server_id(&world, &second))
    );
    let on_second = place::attached(
        Size::new(60, 40),
        Rectangle::new(corner_of(&world, &second), Size::new(120, 100)),
        Rectangle::new(Point::new(0, 0), Size::new(320, 240)),
    );
    assert_ne!(on_second, on_first);
    assert_eq!(corner_of(&world, &dialog), on_second);
    assert!(held(&world, &second).blocked && !held(&world, &first).blocked);
}

/// Verifies: M22.7. Technique: a protocol-driven session. Oracle: Mutter
/// 51, which unmanages a Wayland window whose client unmaps it and maps
/// its transients anew (`detach_foreach_func`): a dialog whose parent is
/// hidden, not destroyed, is placed as a new window is and shown.
#[test]
fn a_dialog_whose_parent_is_hidden_is_placed_anew_as_a_window_of_its_own() {
    let mut world = dialog_world(320, 240);
    let parent = world.shown(200, 160, RED);
    super_drag(&mut world, (70.0, 50.0), (-50.0, -30.0));
    let (dialog, _object) = modal_dialog_of(&mut world, &parent, 100, 60);
    assert_eq!(corner_of(&world, &dialog), Point::new(60, 60));
    parent.surface.attach(None, 0, 0);
    parent.surface.commit();
    world.pump();
    assert_eq!(held(&world, &parent).location, None);
    assert_eq!(held(&world, &dialog).attached_to, None);
    assert!(!held(&world, &dialog).minimised);
    assert_eq!(corner_of(&world, &dialog), Point::new(110, 90));
}

/// Verifies: M22.7. Technique: a protocol-driven session. Oracle: Mutter
/// 51.1, which unmanages a Wayland window its client unmaps, and with it
/// its attachment (`meta_window_should_attach_to_parent` asks a window
/// shown): a dialog that hides itself is attached to nothing and left
/// hidden, and its parent, no longer blocked, is no longer darkened.
#[test]
fn a_dialog_that_hides_itself_is_detached_and_its_parent_no_longer_blocked() {
    let mut world = dialog_world(320, 240);
    let parent = world.shown(200, 160, RED);
    let (dialog, _object) = modal_dialog_of(&mut world, &parent, 100, 60);
    assert!(held(&world, &parent).blocked);
    dialog.surface.attach(None, 0, 0);
    dialog.surface.commit();
    world.pump();
    let hidden = held(&world, &dialog);
    assert_eq!((hidden.location, hidden.attached_to.clone()), (None, None));
    assert!(!held(&world, &parent).blocked);
    settled(&mut world);
    assert_eq!(world.pixel(65, 45), [0xff, 0, 0, 0xff]);
}

/// A window shown, and a chain of `length` modal dialogs of 1 x 1 pixels
/// on it, each of the one before, as one client may make them. The window,
/// and the last dialog's surface.
fn dialog_chain(world: &mut World, length: usize) -> (Window, wl_surface::WlSurface) {
    let root = world.shown(200, 160, RED);
    let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", COMPOSITOR_VERSION);
    let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
    let dialogs: XdgWmDialogV1 = world.bind("xdg_wm_dialog_v1", 1);
    let buffer = world.buffer(1, 1, GREEN);
    let handle = world.handle();
    let mut parent = root.toplevel.clone();
    let mut last = root.surface.clone();
    for _ in 0..length {
        let surface = compositor.create_surface(&handle, ());
        let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
        let toplevel = xdg_surface.get_toplevel(&handle, ());
        toplevel.set_parent(Some(&parent));
        let dialog = dialogs.get_xdg_dialog(&toplevel, &handle, ());
        dialog.set_modal();
        surface.commit();
        world.until(|told| told.configure.is_some(), "the first configure");
        let serial = world.told.configure.take().expect("a serial");
        xdg_surface.ack_configure(serial);
        surface.attach(Some(&buffer), 0, 0);
        surface.commit();
        parent = toplevel;
        last = surface;
    }
    world.pump();
    let windows = world.session.desktop().windows();
    assert_eq!(windows.len(), length + 1);
    assert!(
        windows
            .iter()
            .skip(1)
            .all(|window| window.attached_to.is_some())
    );
    (root, last)
}

/// How many windows the desktop looks at to focus the window of `root` --
/// its chain's last dialog found and focused, the chain raised and told it
/// is activated -- as far as it counts them: its searches of the stack by
/// surface and the dialogs' passes over it
/// ([`atomos_compositor::desktop::Desktop::windows_looked_at`]).
fn focus_cost(world: &mut World, root: &Window) -> u64 {
    let root = server_id(world, root);
    let before = world.session.desktop().windows_looked_at();
    world.session.desktop_mut().focus(&root, Ground::Input);
    world.session.desktop().windows_looked_at() - before
}

/// Verifies: R22.33, M22.7. Technique: boundary -- chains of modal
/// dialogs, each of the one before, as one client may make them, one twice
/// as long as the other. Oracle: the searches of the stack by surface and
/// the dialogs' passes over it, the windows each looks at counted, are
/// linear in the windows, so focusing a chain's first window -- the focus
/// handed down the chain, the chain raised and told it is activated --
/// looks at about twice the windows for the longer chain, counted, not
/// timed; a search made once per window in a pass looks at four times as
/// many, and the cubic passes of the block's first tree eight times.
#[test]
fn a_chain_of_dialogs_twice_as_long_costs_its_passes_about_twice_as_much() {
    let mut short_world = dialog_world(320, 240);
    let (short_root, short_last) = dialog_chain(&mut short_world, 20);
    let short = focus_cost(&mut short_world, &short_root);
    assert_eq!(active(&short_world), Some(short_last.id().protocol_id()));
    let mut long_world = dialog_world(320, 240);
    let (long_root, long_last) = dialog_chain(&mut long_world, 40);
    let long = focus_cost(&mut long_world, &long_root);
    assert_eq!(active(&long_world), Some(long_last.id().protocol_id()));
    assert!(short > 0);
    assert!(
        long * 2 < short * 5,
        "{long} windows looked at for 41 windows, {short} for 21"
    );
}

/// Verifies: M22.7 (a dialog whose parent goes is a window of its own
/// again, placed by today's rule). Technique: a protocol-driven session.
/// Oracle: Mutter 51's `detach_foreach_func`, which maps such a dialog
/// anew, and its placement of a new window: centred on the work area.
#[test]
fn a_dialog_whose_parent_goes_is_placed_anew_as_a_window_of_its_own() {
    let mut world = dialog_world(320, 240);
    let parent = world.shown(200, 160, RED);
    super_drag(&mut world, (70.0, 50.0), (-50.0, -30.0));
    let (dialog, _object) = modal_dialog_of(&mut world, &parent, 100, 60);
    assert_eq!(corner_of(&world, &dialog), Point::new(60, 60));
    parent.toplevel.destroy();
    world.pump();
    assert_eq!(held(&world, &dialog).attached_to, None);
    assert_eq!(corner_of(&world, &dialog), Point::new(110, 90));
    assert_eq!(
        active(&world),
        Some(server_id(&world, &dialog).protocol_id())
    );
}

/// A run of drags of a parent `parent` large with a modal dialog, on an
/// output of `width` x `height`: after each, the dialog is attached, on the
/// output, and where Mutter's constraint puts it.
fn dialog_follows_every_drag(width: i32, height: i32, parent: Size<Logical>, drags: &[(i16, i16)]) {
    let mut world = dialog_world(
        u32::try_from(width).expect("a width"),
        u32::try_from(height).expect("a height"),
    );
    let shown = world.shown(parent.width, parent.height, RED);
    let size = Size::new(parent.width / 2, parent.height / 3);
    let (dialog, _object) = modal_dialog_of(&mut world, &shown, size.width, size.height);
    let output = Rectangle::new(Point::new(0, 0), Size::new(width, height));
    for (turn, &(dx, dy)) in drags.iter().enumerate() {
        let on = Rectangle::new(corner_of(&world, &shown), parent)
            .intersection(output)
            .expect("the parent on the output");
        // By turns the parent grabbed by its corner shown, and the middle,
        // where the dialog is.
        let from = if turn % 2 == 0 {
            (
                f64::from(on.location.x) + 1.0,
                f64::from(on.location.y) + 1.0,
            )
        } else {
            (
                f64::from(on.location.x) + f64::from(on.size.width) / 2.0,
                f64::from(on.location.y) + f64::from(on.size.height) / 2.0,
            )
        };
        super_drag(&mut world, from, (f64::from(dx), f64::from(dy)));
        let at = corner_of(&world, &dialog);
        assert_eq!(
            held(&world, &dialog).attached_to,
            Some(server_id(&world, &shown))
        );
        assert!(
            Rectangle::new(at, size).intersection(output).is_some(),
            "{at:?} off {output:?}"
        );
        let parent_place = Rectangle::new(corner_of(&world, &shown), parent);
        assert_eq!(at, place::attached(size, parent_place, output));
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: M22.7's property, no window ever off all outputs, for an
    /// attached modal dialog. Technique: property over generated drags and
    /// outputs. Oracle: the output itself, and `place::attached`, the
    /// port of Mutter's constraint, held by its own tests to Mutter.
    #[test]
    fn an_attached_dialog_is_never_off_the_output_however_its_parent_is_dragged(
        (width, height) in (160_i32..640, 120_i32..480),
        // A parent of at most 64 % of the output, which is not maximised
        // as it shows.
        (across, down) in (20_i32..80, 20_i32..80),
        drags in proptest::collection::vec((-400_i16..400, -400_i16..400), 1..6),
    ) {
        let parent = Size::new(width * across / 100, height * down / 100);
        dialog_follows_every_drag(width, height, parent, &drags);
    }
}
