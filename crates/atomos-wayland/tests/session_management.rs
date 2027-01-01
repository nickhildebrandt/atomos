// SPDX-License-Identifier: Apache-2.0

//! xdg-session-management over the wire: a session made or found again by
//! its id, one object using it at a time, each window named once under a
//! name of its own, told `restored` once where it asked to be restored, and
//! what each way of ending a session's use leaves -- against the protocol's
//! text (wayland-protocols' staging `xdg-session-management-v1.xml`) as the
//! oracle, each of its errors raised where it says.

mod common;

use std::sync::Arc;

use atomos_wayland::quota;
use atomos_wayland::session_management::SESSION_MANAGEMENT_VERSION;
use atomos_wayland_protocols::xdg_session_management::client::xdg_session_manager_v1::{
    Reason, XdgSessionManagerV1,
};
use atomos_wayland_protocols::xdg_session_management::client::xdg_session_v1::{
    self, XdgSessionV1,
};
use atomos_wayland_protocols::xdg_session_management::client::xdg_toplevel_session_v1::{
    self, XdgToplevelSessionV1,
};
use wayland_client::Proxy;
use wayland_client::backend::ObjectId;
use wayland_client::backend::protocol::{Argument, Message};

use common::client::{Event, Inert};
use common::{Window, World};

/// `xdg_session_manager_v1.error`'s codes.
const IN_USE: u32 = 1;
const INVALID_REASON: u32 = 3;

/// `xdg_session_v1.error`'s codes.
const NAME_IN_USE: u32 = 1;
const ALREADY_MAPPED: u32 = 2;
const INVALID_NAME: u32 = 3;
const ALREADY_ADDED: u32 = 4;

/// A world with the manager bound.
fn managing() -> (World, XdgSessionManagerV1) {
    let mut world = World::new();
    let manager = world.bind::<XdgSessionManagerV1>(SESSION_MANAGEMENT_VERSION);
    (world, manager)
}

/// A session asked for by `id`, or a new one.
fn session(world: &mut World, manager: &XdgSessionManagerV1, id: Option<&str>) -> XdgSessionV1 {
    let session = manager.get_session(Reason::Launch, id.map(common::wire), &world.queue(), ());
    world.pump();
    session
}

/// What the client was told of its sessions and windows' sessions since it
/// was last asked, in order.
fn told(world: &mut World) -> Vec<String> {
    world
        .heard()
        .into_iter()
        .filter_map(|event| match event {
            Event::Session(_, xdg_session_v1::Event::Created { session_id }) => {
                Some(format!("created {session_id}"))
            }
            Event::Session(_, xdg_session_v1::Event::Restored) => Some("restored".to_owned()),
            Event::Session(_, xdg_session_v1::Event::Replaced) => Some("replaced".to_owned()),
            Event::ToplevelSession(_, xdg_toplevel_session_v1::Event::Restored) => {
                Some("window restored".to_owned())
            }
            _ => None,
        })
        .collect()
}

/// A window made and not committed yet: one a client may still ask to be
/// restored.
fn unmapped(world: &mut World) -> Window {
    let surface = world.surface();
    let wm_base = world.wm_base.clone();
    let xdg_surface = world.xdg_surface(&wm_base, &surface);
    let toplevel = xdg_surface.get_toplevel(&world.queue(), ());
    world.pump();
    Window {
        surface,
        xdg_surface,
        toplevel,
    }
}

/// `window` named `name` in `session`, to be restored or only kept.
fn named(
    world: &mut World,
    session: &XdgSessionV1,
    window: &Window,
    name: &str,
    restore: bool,
) -> XdgToplevelSessionV1 {
    let object = if restore {
        session.restore_toplevel(&window.toplevel, common::wire(name), &world.queue(), ())
    } else {
        session.add_toplevel(&window.toplevel, common::wire(name), &world.queue(), ())
    };
    world.pump();
    object
}

/// The session and name the compositor holds the last window made by, and
/// whether it is to be restored.
fn name_of_last(world: &World) -> Option<(String, String, bool)> {
    world
        .server
        .toplevels
        .last()
        .expect("a window")
        .session_name()
        .map(|named| (named.session, named.name, named.restoring))
}

#[test]
fn a_new_session_is_given_the_compositor_s_id_and_a_kept_one_is_restored() {
    let (mut world, manager) = managing();
    let first = session(&mut world, &manager, None);
    assert_eq!(told(&mut world), ["created first"]);
    assert_eq!(world.server.sessions.in_use(), ["first"]);
    // An id the compositor keeps nothing of and nobody uses is a new
    // session, as the protocol says: the client is told a new id.
    let _unknown = session(&mut world, &manager, Some("forgotten"));
    assert_eq!(told(&mut world), ["created second"]);
    // One it keeps is restored, under its own id.
    world.server.sessions_kept.push("kept".to_owned());
    let _kept = session(&mut world, &manager, Some("kept"));
    assert_eq!(told(&mut world), ["restored"]);
    assert_eq!(world.server.sessions.in_use(), ["first", "second", "kept"]);
    // Destroyed, it is in use no more, and kept: nothing is forgotten.
    first.destroy();
    world.pump();
    assert_eq!(world.server.sessions.in_use(), ["second", "kept"]);
    assert_eq!(world.server.sessions_told, Vec::<String>::new());
    world.assert_served();
}

#[test]
fn a_session_in_use_by_its_own_client_is_refused() {
    let (mut world, manager) = managing();
    let _first = session(&mut world, &manager, None);
    let _again = session(&mut world, &manager, Some("first"));
    world.assert_refused("xdg_session_manager_v1", IN_USE);
}

#[test]
fn a_session_in_use_by_another_client_is_taken_over_and_its_old_object_goes_inert() {
    let (mut world, manager) = managing();
    let first = session(&mut world, &manager, None);
    let window = world.window();
    let _object = named(&mut world, &first, &window, "main", false);
    assert_eq!(told(&mut world), ["created first"]);
    let mut seated = world.seated_neighbour();
    let theirs: XdgSessionManagerV1 = world.neighbour_bind(&mut seated, SESSION_MANAGEMENT_VERSION);
    let _taken = theirs.get_session(
        Reason::Recover,
        Some(common::wire("first")),
        &seated.neighbour.queue(),
        (),
    );
    let heard = world.neighbour_heard(&mut seated.neighbour);
    assert!(
        matches!(
            heard.as_slice(),
            [Event::Session(_, xdg_session_v1::Event::Restored)]
        ),
        "{heard:?}"
    );
    // The client that used it is told, and its window is named no more.
    assert_eq!(told(&mut world), ["replaced"]);
    assert_eq!(name_of_last(&world), None);
    assert_eq!(world.server.sessions.in_use(), ["first"]);
    // Its object, inert, names nothing and removes nothing.
    let other = world.window();
    let _ignored = named(&mut world, &first, &other, "other", false);
    assert_eq!(name_of_last(&world), None);
    first.remove_toplevel(common::wire("main"));
    first.remove();
    world.pump();
    assert_eq!(world.server.sessions_told, Vec::<String>::new());
    assert_eq!(world.server.sessions.in_use(), ["first"]);
    world.assert_served();
}

#[test]
fn a_session_the_compositor_can_give_no_id_is_inert_and_told_nothing() {
    let (mut world, manager) = managing();
    world.server.naming = atomos_wayland_harness::Naming::Listed(Vec::new());
    let inert = session(&mut world, &manager, None);
    assert_eq!(told(&mut world), Vec::<String>::new());
    assert_eq!(world.server.sessions.in_use(), Vec::<String>::new());
    let window = world.window();
    let object = named(&mut world, &inert, &window, "main", false);
    assert_eq!(name_of_last(&world), None);
    object.rename(common::wire("other"));
    inert.destroy();
    world.assert_served();
}

/// Verifies: M22.294. Technique: error guessing -- a compositor that
/// answers a new session with an id in use, against the handler's
/// contract (archreview-r115 R115-9). Oracle: invariant -- no id is held by
/// two sessions in use: the second session is inert and told nothing, and
/// the first keeps its id.
#[test]
fn a_session_the_compositor_names_with_an_id_in_use_is_inert() {
    let (mut world, manager) = managing();
    world.server.naming =
        atomos_wayland_harness::Naming::Listed(vec!["first".to_owned(), "first".to_owned()]);
    let _first = session(&mut world, &manager, None);
    assert_eq!(told(&mut world), ["created first"]);
    let second = session(&mut world, &manager, None);
    assert_eq!(told(&mut world), Vec::<String>::new());
    assert_eq!(world.server.sessions.in_use(), ["first"]);
    let window = world.window();
    let _object = named(&mut world, &second, &window, "main", false);
    assert_eq!(name_of_last(&world), None);
    world.assert_served();
}

#[test]
fn a_reason_outside_the_enumeration_is_refused() {
    // get_session with reason 4: no typed call sends it.
    let (world, manager) = managing();
    send_get_session(&world, &manager, 4, None);
    let mut world = world;
    world.assert_refused("xdg_session_manager_v1", INVALID_REASON);
}

#[test]
fn a_session_id_empty_or_longer_than_any_made_is_a_new_session() {
    // The protocol: an id that names no session is taken as none.
    // Technique: boundary values of the id's length. Oracle: each is told
    // a new id, and the connection serves on.
    let (mut world, manager) = managing();
    for id in [
        String::new(),
        "x".repeat(quota::SESSION_NAME_BYTES),
        "x".repeat(quota::SESSION_NAME_BYTES + 1),
    ] {
        let _new = session(&mut world, &manager, Some(&id));
    }
    assert_eq!(
        told(&mut world),
        ["created first", "created second", "created third"]
    );
    world.assert_served();
}

/// `xdg_session_manager_v1.get_session` sent with `reason` as it is.
fn send_get_session(world: &World, manager: &XdgSessionManagerV1, reason: u32, id: Option<&str>) {
    let id = id.map(|id| Box::new(std::ffi::CString::new(id).expect("no NUL in the id")));
    world
        .connection
        .backend()
        .send_request(
            Message {
                sender_id: manager.id(),
                opcode: 1,
                args: [
                    Argument::NewId(ObjectId::null()),
                    Argument::Uint(reason),
                    Argument::Str(id),
                ]
                .into_iter()
                .collect(),
            },
            Some(Arc::new(Inert)),
            Some((XdgSessionV1::interface(), SESSION_MANAGEMENT_VERSION)),
        )
        .expect("the request sent");
}

#[test]
fn a_window_named_to_be_restored_is_told_so_once_with_its_first_configure() {
    let (mut world, manager) = managing();
    world.server.sessions_kept.push("kept".to_owned());
    let kept = session(&mut world, &manager, Some("kept"));
    let window = unmapped(&mut world);
    let _object = named(&mut world, &kept, &window, "main", true);
    assert_eq!(
        name_of_last(&world),
        Some(("kept".to_owned(), "main".to_owned(), true))
    );
    window.surface.commit();
    world.pump();
    let toplevel = world.server.toplevels.last().expect("a window").clone();
    toplevel.tell_restored();
    let _serial = toplevel.send_configure();
    toplevel.tell_restored();
    assert_eq!(told(&mut world), ["restored", "window restored"]);
    world.assert_served();
}

#[test]
fn a_window_only_added_is_kept_and_never_told_it_is_restored() {
    let (mut world, manager) = managing();
    let first = session(&mut world, &manager, None);
    let window = world.configured_window();
    let _object = named(&mut world, &first, &window, "main", false);
    assert_eq!(
        name_of_last(&world),
        Some(("first".to_owned(), "main".to_owned(), false))
    );
    world
        .server
        .toplevels
        .last()
        .expect("a window")
        .tell_restored();
    assert_eq!(told(&mut world), ["created first"]);
    world.assert_served();
}

#[test]
fn a_window_restored_after_its_first_configure_is_refused() {
    let (mut world, manager) = managing();
    let first = session(&mut world, &manager, None);
    let window = world.configured_window();
    let _object = named(&mut world, &first, &window, "main", true);
    let said = world.assert_refused("xdg_session_v1", ALREADY_MAPPED);
    assert_eq!(said, "a window is restored before its first commit");
}

#[test]
fn a_window_named_twice_is_refused() {
    let (mut world, manager) = managing();
    let first = session(&mut world, &manager, None);
    let second = session(&mut world, &manager, None);
    let window = world.window();
    let _object = named(&mut world, &first, &window, "main", false);
    let _again = named(&mut world, &second, &window, "main", false);
    let said = world.assert_refused("xdg_session_v1", ALREADY_ADDED);
    assert_eq!(said, "the window is named in a session already");
}

#[test]
fn a_name_another_window_of_the_session_has_is_refused_until_that_window_is_gone() {
    let (mut world, manager) = managing();
    let first = session(&mut world, &manager, None);
    let one = world.window();
    let _object = named(&mut world, &first, &one, "main", false);
    // Gone, the window leaves its name free.
    one.toplevel.destroy();
    world.pump();
    let two = world.window();
    let _object = named(&mut world, &first, &two, "main", false);
    assert_eq!(
        name_of_last(&world),
        Some(("first".to_owned(), "main".to_owned(), false))
    );
    let three = world.window();
    let _object = named(&mut world, &first, &three, "main", false);
    let said = world.assert_refused("xdg_session_v1", NAME_IN_USE);
    assert_eq!(said, "another window of the session has that name");
}

#[test]
fn a_name_empty_or_too_long_is_refused() {
    for name in [String::new(), "n".repeat(quota::SESSION_NAME_BYTES + 1)] {
        let (mut world, manager) = managing();
        let first = session(&mut world, &manager, None);
        let window = world.window();
        let _object = named(&mut world, &first, &window, &name, false);
        let said = world.assert_refused("xdg_session_v1", INVALID_NAME);
        assert_eq!(
            said,
            format!(
                "a window's name is 1 to {} bytes",
                quota::SESSION_NAME_BYTES
            )
        );
    }
}

#[test]
fn a_window_renamed_is_kept_under_its_new_name() {
    let (mut world, manager) = managing();
    let first = session(&mut world, &manager, None);
    let window = world.window();
    let object = named(&mut world, &first, &window, "main", false);
    object.rename(common::wire("editor"));
    world.pump();
    assert_eq!(
        name_of_last(&world),
        Some(("first".to_owned(), "editor".to_owned(), false))
    );
    assert_eq!(world.server.sessions_told, ["renamed first main editor"]);
    // Renamed to its own name, it keeps it.
    object.rename(common::wire("editor"));
    world.pump();
    assert_eq!(world.server.sessions_told.len(), 2);
    world.assert_served();
}

#[test]
fn a_rename_to_another_window_s_name_or_to_no_name_is_refused() {
    let (mut world, manager) = managing();
    let first = session(&mut world, &manager, None);
    let one = world.window();
    let _one = named(&mut world, &first, &one, "main", false);
    let two = world.window();
    let object = named(&mut world, &first, &two, "other", false);
    object.rename(common::wire("main"));
    world.assert_refused("xdg_session_v1", NAME_IN_USE);

    let (mut world, manager) = managing();
    let first = session(&mut world, &manager, None);
    let window = world.window();
    let object = named(&mut world, &first, &window, "main", false);
    object.rename(common::wire(""));
    world.assert_refused("xdg_session_v1", INVALID_NAME);
}

#[test]
fn a_window_removed_from_its_session_is_named_no_more_and_forgotten() {
    let (mut world, manager) = managing();
    let first = session(&mut world, &manager, None);
    let one = world.window();
    let object = named(&mut world, &first, &one, "main", false);
    let two = world.window();
    let _two = named(&mut world, &first, &two, "other", false);
    first.remove_toplevel(common::wire("main"));
    world.pump();
    assert_eq!(world.server.sessions_told, ["window removed first main"]);
    assert_eq!(world.server.toplevels[0].session_name(), None);
    assert_eq!(
        name_of_last(&world),
        Some(("first".to_owned(), "other".to_owned(), false))
    );
    // Its object renames nothing now; the window may be named again.
    object.rename(common::wire("renamed"));
    world.pump();
    assert_eq!(world.server.sessions_told.len(), 1);
    let again = named(&mut world, &first, &one, "main", false);
    assert_eq!(
        world.server.toplevels[0]
            .session_name()
            .map(|named| named.name),
        Some("main".to_owned())
    );
    // The object it had before, destroyed, leaves the new one alone.
    object.destroy();
    world.pump();
    again.rename(common::wire("main again"));
    world.pump();
    assert_eq!(
        world.server.toplevels[0]
            .session_name()
            .map(|named| named.name),
        Some("main again".to_owned())
    );
    world.assert_served();
}

#[test]
fn a_window_s_object_destroyed_leaves_it_named_and_tells_it_nothing() {
    let (mut world, manager) = managing();
    world.server.sessions_kept.push("kept".to_owned());
    let kept = session(&mut world, &manager, Some("kept"));
    let window = unmapped(&mut world);
    let object = named(&mut world, &kept, &window, "main", true);
    object.destroy();
    window.surface.commit();
    world.pump();
    let toplevel = world.server.toplevels.last().expect("a window").clone();
    toplevel.tell_restored();
    assert_eq!(told(&mut world), ["restored"]);
    assert_eq!(
        name_of_last(&world),
        Some(("kept".to_owned(), "main".to_owned(), true))
    );
}

#[test]
fn a_session_destroyed_leaves_a_window_named_in_another_since_named_there() {
    // A window removed from one session and named in another: the first
    // session's end names it no more in the first, and leaves its name in
    // the second.
    let (mut world, manager) = managing();
    let first = session(&mut world, &manager, None);
    let second = session(&mut world, &manager, None);
    let window = world.window();
    let _object = named(&mut world, &first, &window, "main", false);
    first.remove_toplevel(common::wire("main"));
    let _again = named(&mut world, &second, &window, "moved", false);
    first.destroy();
    world.pump();
    assert_eq!(
        name_of_last(&world),
        Some(("second".to_owned(), "moved".to_owned(), false))
    );
    world.assert_served();
}

#[test]
fn a_session_removed_is_forgotten_and_names_its_windows_no_more() {
    let (mut world, manager) = managing();
    let first = session(&mut world, &manager, None);
    let window = world.window();
    let _object = named(&mut world, &first, &window, "main", false);
    first.remove();
    world.pump();
    assert_eq!(world.server.sessions_told, ["removed first"]);
    assert_eq!(name_of_last(&world), None);
    assert_eq!(world.server.sessions.in_use(), Vec::<String>::new());
    world.assert_served();
}

#[test]
fn a_session_destroyed_or_whose_client_left_names_its_windows_no_more() {
    let (mut world, manager) = managing();
    let first = session(&mut world, &manager, None);
    let window = world.window();
    let _object = named(&mut world, &first, &window, "main", false);
    first.destroy();
    world.pump();
    assert_eq!(name_of_last(&world), None);
    assert_eq!(world.server.sessions_told, Vec::<String>::new());

    // A client that leaves leaves no session in use.
    let mut seated = world.seated_neighbour();
    let theirs: XdgSessionManagerV1 = world.neighbour_bind(&mut seated, SESSION_MANAGEMENT_VERSION);
    let _theirs = theirs.get_session(Reason::SessionRestore, None, &seated.neighbour.queue(), ());
    let _heard = world.neighbour_heard(&mut seated.neighbour);
    assert_eq!(world.server.sessions.in_use(), ["second"]);
    drop(seated);
    world.pump();
    assert_eq!(world.server.sessions.in_use(), Vec::<String>::new());
    // The manager destroyed, the sessions it made live on.
    let made = session(&mut world, &manager, None);
    manager.destroy();
    world.pump();
    assert_eq!(world.server.sessions.in_use(), ["third"]);
    made.destroy();
    world.assert_served();
}
