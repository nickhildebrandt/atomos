// SPDX-License-Identifier: Apache-2.0

//! xdg-dialog over the wire, held to the protocol's specification
//! (`staging/xdg-dialog/xdg-dialog-v1.xml`, wayland-protocols 1.50): a
//! window's modal hint kept as its client set it last and told the
//! compositor as it changes, taken back when the dialog object goes, a
//! second dialog object of one window refused with `already_used`, a new
//! one allowed once the first is gone, and the object of a window no
//! longer alive inert.

mod common;

use atomos_wayland::dialog::{DIALOG_VERSION, DialogState};
use atomos_wayland_harness::Harness;
use atomos_wayland_protocols::xdg_dialog::client::xdg_wm_dialog_v1::XdgWmDialogV1;

use common::World;
use common::served::Quiet;

/// The code of `xdg_wm_dialog_v1.error.already_used`.
const DIALOG_ALREADY_USED: u32 = 0;

/// Whether the compositor holds the last window made as modal.
fn last_is_modal(world: &World) -> bool {
    world.server.toplevels.last().expect("a window").is_modal()
}

/// Verifies: M22.7. Technique: a protocol session. Oracle: the
/// specification's `set_modal` and `unset_modal` ("hints that the dialog
/// has modal behavior", "drops the hint"); each change told once.
#[test]
fn a_window_s_modal_hint_is_kept_as_its_dialog_object_set_it_last() {
    let mut world = World::new();
    let dialogs = world.bind::<XdgWmDialogV1>(DIALOG_VERSION);
    let window = world.window();
    let surface = world
        .server
        .toplevels
        .last()
        .expect("a window")
        .wl_surface()
        .clone();
    let dialog = dialogs.get_xdg_dialog(&window.toplevel, &world.queue(), ());
    world.pump();
    assert!(
        !last_is_modal(&world),
        "a dialog object alone hints nothing"
    );
    dialog.set_modal();
    world.pump();
    assert!(last_is_modal(&world));
    // The same hint again changes nothing, and is told no second time.
    dialog.set_modal();
    world.pump();
    dialog.unset_modal();
    world.pump();
    assert!(!last_is_modal(&world));
    assert_eq!(
        world.server.modal_told,
        [(surface.clone(), true), (surface, false)]
    );
    // The manager's going leaves the objects it made.
    dialogs.destroy();
    dialog.set_modal();
    world.pump();
    assert!(last_is_modal(&world));
    world.assert_served();
}

/// Verifies: M22.7. Technique: a protocol session. Oracle: the
/// specification's `xdg_dialog_v1.destroy` ("If this object is destroyed
/// before the related `xdg_toplevel`, the compositor should unapply its
/// effects") and `get_xdg_dialog`'s `already_used` for a window that has
/// an object alive alone.
#[test]
fn a_dialog_object_s_going_takes_its_hint_back_and_frees_its_window() {
    let mut world = World::new();
    let dialogs = world.bind::<XdgWmDialogV1>(DIALOG_VERSION);
    let window = world.window();
    let surface = world
        .server
        .toplevels
        .last()
        .expect("a window")
        .wl_surface()
        .clone();
    let dialog = dialogs.get_xdg_dialog(&window.toplevel, &world.queue(), ());
    dialog.set_modal();
    dialog.destroy();
    world.pump();
    assert!(!last_is_modal(&world), "the hint goes with its object");
    assert_eq!(
        world.server.modal_told,
        [(surface.clone(), true), (surface, false)]
    );
    let again = dialogs.get_xdg_dialog(&window.toplevel, &world.queue(), ());
    again.set_modal();
    world.pump();
    assert!(
        last_is_modal(&world),
        "a window may be given a dialog object again"
    );
    world.assert_served();
}

/// Verifies: M22.7. Technique: a protocol session. Oracle: the
/// specification's `get_xdg_dialog` ("Compositors must raise an
/// `already_used` error if clients attempt to create multiple
/// `xdg_dialog_v1` objects for the same `xdg_toplevel`"), the error of the
/// interface that defines it.
#[test]
fn a_second_dialog_object_of_one_window_is_refused() {
    let mut world = World::new();
    let dialogs = world.bind::<XdgWmDialogV1>(DIALOG_VERSION);
    let window = world.window();
    let _first = dialogs.get_xdg_dialog(&window.toplevel, &world.queue(), ());
    world.pump();
    let _second = dialogs.get_xdg_dialog(&window.toplevel, &world.queue(), ());
    world.assert_refused("xdg_wm_dialog_v1", DIALOG_ALREADY_USED);
}

/// Verifies: M22.7. Technique: a protocol session. Oracle: the
/// specification's `xdg_dialog_v1` ("If the `xdg_toplevel` is destroyed,
/// the `xdg_dialog_v1` becomes inert"); the hint goes with the window, and
/// the compositor is told nothing after.
#[test]
fn the_dialog_object_of_a_window_gone_is_inert() {
    let mut world = World::new();
    let dialogs = world.bind::<XdgWmDialogV1>(DIALOG_VERSION);
    let window = world.window();
    let toplevel = world.server.toplevels.last().expect("a window").clone();
    let surface = toplevel.wl_surface().clone();
    let dialog = dialogs.get_xdg_dialog(&window.toplevel, &world.queue(), ());
    dialog.set_modal();
    world.pump();
    window.toplevel.destroy();
    world.pump();
    assert!(!toplevel.is_alive());
    assert!(!toplevel.is_modal(), "a window gone is no dialog");
    let told = vec![(surface, true)];
    assert_eq!(world.server.modal_told, told);
    dialog.unset_modal();
    dialog.set_modal();
    world.pump();
    assert!(!toplevel.is_modal());
    assert_eq!(world.server.modal_told, told);
    dialog.destroy();
    world.pump();
    assert_eq!(world.server.modal_told, told);
    world.assert_served();
}

/// Verifies: M22.7. Technique: a protocol session. Oracle: xdg-shell's
/// `set_parent`, applied at once: the compositor is told a window's parent
/// as it is set; the modal hint is kept whatever the parent.
#[test]
fn a_parent_set_is_told_as_it_arrives() {
    let mut world = World::new();
    let dialogs = world.bind::<XdgWmDialogV1>(DIALOG_VERSION);
    let parent = world.window();
    let child = world.window();
    let (parent_surface, child_surface) = {
        let toplevels = &world.server.toplevels;
        (
            toplevels[toplevels.len() - 2].wl_surface().clone(),
            toplevels[toplevels.len() - 1].wl_surface().clone(),
        )
    };
    let dialog = dialogs.get_xdg_dialog(&child.toplevel, &world.queue(), ());
    dialog.set_modal();
    child.toplevel.set_parent(Some(&parent.toplevel));
    world.pump();
    let child_window = world.server.toplevels.last().expect("a window").clone();
    assert_eq!(child_window.parent(), Some(parent_surface));
    assert!(child_window.is_modal());
    child.toplevel.set_parent(None);
    world.pump();
    assert_eq!(child_window.parent(), None);
    assert!(child_window.is_modal());
    assert_eq!(
        world.server.parents_told,
        [child_surface.clone(), child_surface]
    );
    world.assert_served();
}

/// Verifies: M22.7. Technique: a protocol session on a compositor that
/// keeps every handler's default, told of no parent and no hint. Oracle:
/// the specification and xdg-shell's `set_parent`: both are the window's,
/// kept by the crate whatever the compositor does with them.
#[test]
fn a_compositor_keeping_the_defaults_leaves_each_window_its_parent_and_hint() {
    let mut world = World::<Quiet>::served();
    let dialogs = world.bind::<XdgWmDialogV1>(DIALOG_VERSION);
    let parent = world.window();
    let child = world.window();
    let dialog = dialogs.get_xdg_dialog(&child.toplevel, &world.queue(), ());
    child.toplevel.set_parent(Some(&parent.toplevel));
    dialog.set_modal();
    world.pump();
    let [parent_window, child_window] = &world.server.toplevels[..] else {
        panic!("two windows, not {}", world.server.toplevels.len());
    };
    assert_eq!(
        child_window.parent(),
        Some(parent_window.wl_surface().clone())
    );
    assert!(child_window.is_modal());
    assert!(!parent_window.is_modal());
    world.assert_served();
}

/// Verifies: M22.7. Technique: boundary. Oracle: the specification's
/// `xdg_wm_dialog_v1`, version 1, as the compositor.md globals table serves
/// it.
#[test]
fn the_global_is_served_at_its_version() {
    let display = atomos_wayland_server::Display::<Harness>::new(atomos_wayland::quota::IDS)
        .expect("a display");
    let state = DialogState::new::<Harness>(&display.handle());
    let info = display
        .handle()
        .backend_handle()
        .global_info(&state.global())
        .expect("the global");
    assert_eq!(
        (info.interface.name, info.version),
        ("xdg_wm_dialog_v1", DIALOG_VERSION)
    );
    assert_eq!(DIALOG_VERSION, 1);
}
