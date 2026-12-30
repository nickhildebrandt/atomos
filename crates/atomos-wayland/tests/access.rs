// SPDX-License-Identifier: Apache-2.0

//! The privilege gate end to end (rules R22.34, desktop-quality SE-16 and
//! SE-17, the breaker SE-B7): for every access a client can have -- the
//! public socket's, a sandbox's, each shell role's -- the privileged
//! globals it is shown are exactly those [`access::ROLES`] gives it, and a
//! bind of any other by its name, guessed, ends the client as a bind of a
//! global that does not exist.

mod common;

use std::collections::BTreeSet;
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use atomos_wayland::access::{self, Access, ClientAccess, Privilege, SandboxIdentity};
use atomos_wayland_protocols::atomos_clipboard_history::client::atomos_clipboard_history_v1::AtomosClipboardHistoryV1;
use atomos_wayland_protocols::desktop_shell::client::atomos_desktop_shell_v1::AtomosDesktopShellV1;
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_manager_v1::ExtDataControlManagerV1;
use atomos_wayland_protocols::ext_session_lock::client::ext_session_lock_manager_v1::ExtSessionLockManagerV1;
use atomos_wayland_protocols::input_method::client::zwp_input_method_manager_v2::ZwpInputMethodManagerV2;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::security_context::client::wp_security_context_manager_v1::WpSecurityContextManagerV1;
use atomos_wayland_protocols::virtual_keyboard::client::zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1;
use atomos_wayland_server::Display;
use atomos_wayland_server::protocol::ProtocolError;

use common::World;
use common::client::Heard;

/// `wl_display.error.invalid_object`.
const INVALID_OBJECT: u32 = 0;

/// Each privileged global this crate serves, by its privilege.
const SERVED: [(Privilege, &str); 7] = [
    (Privilege::SessionLock, "ext_session_lock_manager_v1"),
    (Privilege::SecurityContext, "wp_security_context_manager_v1"),
    (Privilege::InputMethod, "zwp_input_method_manager_v2"),
    (
        Privilege::VirtualKeyboard,
        "zwp_virtual_keyboard_manager_v1",
    ),
    (Privilege::Shell, "atomos_desktop_shell_v1"),
    (Privilege::DataControl, "ext_data_control_manager_v1"),
    (Privilege::ClipboardHistory, "atomos_clipboard_history_v1"),
];

/// Every access a client can have; `None` is a client inserted without a
/// `ClientAccess` at all.
fn accesses() -> Vec<Option<Access>> {
    let mut every = vec![
        None,
        Some(Access::Public),
        Some(Access::Sandboxed(SandboxIdentity::default())),
    ];
    every.extend(ShellRole::ALL.map(|role| Some(Access::Shell(role))));
    every
}

fn world(access: Option<&Access>) -> World {
    match access {
        Some(access) => World::served_as(access.clone()),
        None => World::served(),
    }
}

/// The privileged globals `access` should be shown.
fn expected(access: Option<&Access>) -> BTreeSet<&'static str> {
    let privileges = match access {
        Some(Access::Shell(role)) => access::privileges(*role),
        _ => &[],
    };
    SERVED
        .iter()
        .filter(|(privilege, _)| privileges.contains(privilege))
        .map(|(_, name)| *name)
        .collect()
}

/// The privileged globals a client was shown.
fn shown(heard: &Heard) -> BTreeSet<&'static str> {
    SERVED
        .iter()
        .map(|(_, name)| *name)
        .filter(|name| heard.globals.iter().any(|global| global.interface == *name))
        .collect()
}

/// Each privileged global's name in the registry, the same in every
/// world: read from the roles that are shown them.
fn names() -> Vec<(&'static str, u32)> {
    [
        ShellRole::Panel,
        ShellRole::Lock,
        ShellRole::Launcher,
        ShellRole::InputMethod,
        ShellRole::ClipboardHistory,
    ]
    .into_iter()
    .flat_map(|role| {
        let world = World::<common::server::Server>::served_as(Access::Shell(role));
        SERVED
            .iter()
            .filter_map(|(_, name)| {
                world
                    .heard
                    .globals
                    .iter()
                    .find(|global| global.interface == *name)
                    .map(|global| (*name, global.name))
            })
            .collect::<Vec<_>>()
    })
    .collect()
}

#[test]
fn each_access_is_shown_exactly_the_privileged_globals_its_role_has() {
    for access in accesses() {
        let world = world(access.as_ref());
        assert_eq!(shown(&world.heard), expected(access.as_ref()), "{access:?}");
        // Every client is shown the public globals.
        assert!(
            world
                .heard
                .globals
                .iter()
                .any(|global| global.interface == "wl_compositor"),
            "{access:?}"
        );
    }
}

#[test]
fn a_privileged_global_bound_by_a_guessed_name_ends_every_client_not_given_it() {
    let names = names();
    assert_eq!(names.len(), SERVED.len(), "each served global named");
    for access in accesses() {
        let allowed = expected(access.as_ref());
        for (interface, name) in &names {
            let mut world = world(access.as_ref());
            let queue = world.queue();
            match *interface {
                "ext_session_lock_manager_v1" => {
                    let _ = world.registry.bind::<ExtSessionLockManagerV1, (), Heard>(
                        *name,
                        1,
                        &queue,
                        (),
                    );
                }
                "wp_security_context_manager_v1" => {
                    let _ = world
                        .registry
                        .bind::<WpSecurityContextManagerV1, (), Heard>(*name, 1, &queue, ());
                }
                "atomos_desktop_shell_v1" => {
                    let _ = world.registry.bind::<AtomosDesktopShellV1, (), Heard>(
                        *name,
                        1,
                        &queue,
                        (),
                    );
                }
                "ext_data_control_manager_v1" => {
                    let _ = world.registry.bind::<ExtDataControlManagerV1, (), Heard>(
                        *name,
                        1,
                        &queue,
                        (),
                    );
                }
                "atomos_clipboard_history_v1" => {
                    let _ = world.registry.bind::<AtomosClipboardHistoryV1, (), Heard>(
                        *name,
                        1,
                        &queue,
                        (),
                    );
                }
                "zwp_input_method_manager_v2" => {
                    let _ = world.registry.bind::<ZwpInputMethodManagerV2, (), Heard>(
                        *name,
                        1,
                        &queue,
                        (),
                    );
                }
                _ => {
                    let _ = world
                        .registry
                        .bind::<ZwpVirtualKeyboardManagerV1, (), Heard>(*name, 1, &queue, ());
                }
            }
            if allowed.contains(interface) {
                world.assert_served();
            } else {
                // On the registry, as libwayland's `registry_bind` posts it.
                // A global hidden from it is no global: said as absent.
                let message = world.assert_refused("wl_registry", INVALID_OBJECT);
                assert_eq!(
                    message,
                    format!("wl_registry#2.bind: there is no global {name}"),
                    "{access:?}: {interface}"
                );
            }
        }
    }
}

/// The global `privilege` shows: every privilege names one, which the
/// match holds -- a privilege added with no global does not compile here.
const fn global_of(privilege: Privilege) -> &'static str {
    match privilege {
        Privilege::SessionLock => "ext_session_lock_manager_v1",
        Privilege::SecurityContext => "wp_security_context_manager_v1",
        Privilege::InputMethod => "zwp_input_method_manager_v2",
        Privilege::VirtualKeyboard => "zwp_virtual_keyboard_manager_v1",
        Privilege::Shell => "atomos_desktop_shell_v1",
        Privilege::DataControl => "ext_data_control_manager_v1",
        Privilege::ClipboardHistory => "atomos_clipboard_history_v1",
    }
}

#[test]
fn every_privilege_a_role_holds_shows_it_a_served_global() {
    for (role, held) in access::ROLES {
        let access = Access::Shell(*role);
        let world = world(Some(&access));
        let shown = shown(&world.heard);
        for privilege in *held {
            assert!(
                shown.contains(global_of(*privilege)),
                "{role:?}: {privilege:?}"
            );
        }
        assert_eq!(shown.len(), held.len(), "{role:?}");
    }
}

/// Verifies: decision 0303, item 6 (data-control a privilege of the
/// history's role alone, never the lock's); D-20261224-1413-13 (the
/// history's keeping of a copy past its program, its own global); SE-17.
/// Technique: partition over every role. Oracle: specification.
///
/// Security invariant, class S (decision 0303, item 6; SE-17): no role
/// but the history's holds data-control or the history's own global, since
/// its holder reads every copy of every program whatever has the focus,
/// and its stand-in is made the clipboard of every program; an absence
/// here is the property itself.
#[test]
fn data_control_is_the_clipboard_history_s_alone() {
    for role in ShellRole::ALL {
        let held = access::privileges(role);
        let history = role == ShellRole::ClipboardHistory;
        assert_eq!(held.contains(&Privilege::DataControl), history, "{role:?}");
        assert_eq!(
            held.contains(&Privilege::ClipboardHistory),
            history,
            "{role:?}"
        );
    }
    assert_eq!(
        access::privileges(ShellRole::ClipboardHistory),
        [Privilege::DataControl, Privilege::ClipboardHistory]
    );
}

#[test]
fn a_client_s_access_and_role_are_read_from_how_it_was_inserted() {
    let world = World::<common::server::Server>::served_as(Access::Shell(ShellRole::Switcher));
    assert_eq!(access::role_of(&world.client), Some(ShellRole::Switcher));
    assert_eq!(
        access::access_of(&world.client),
        Access::Shell(ShellRole::Switcher)
    );
    assert!(access::permits(&world.client, Privilege::Shell));
    assert!(!access::permits(&world.client, Privilege::SessionLock));
    let sandboxed =
        World::<common::server::Server>::served_as(Access::Sandboxed(SandboxIdentity::default()));
    assert_eq!(access::role_of(&sandboxed.client), None);
    assert_eq!(
        access::ClientAccess::shell(ShellRole::Lock).access(),
        &Access::Shell(ShellRole::Lock)
    );
    // A client inserted without a ClientAccess is public.
    let unnamed = World::<common::server::Server>::served();
    assert_eq!(access::access_of(&unnamed.client), Access::Public);
    assert_eq!(access::role_of(&unnamed.client), None);
}

#[test]
fn a_client_s_access_keeps_the_protocol_error_it_was_ended_with() {
    let mut display = Display::<()>::new().expect("a display");
    let mut handle = display.handle();
    let (_ours, theirs) = UnixStream::pair().expect("a pair");
    let access = Arc::new(ClientAccess::public());
    let client = handle
        .insert_client(theirs, access.clone())
        .expect("the client inserted");
    assert!(!access.is_disconnected());
    client.kill(
        &handle,
        ProtocolError {
            code: 3,
            object_id: 1,
            object_interface: "wl_display".to_owned(),
            message: "ended by the test".to_owned(),
        },
    );
    display.dispatch_clients(&mut ()).expect("dispatched");
    assert!(access.is_disconnected());
    let error = access.protocol_error().expect("ended for a protocol error");
    assert_eq!(
        (error.code, error.object_interface.as_str()),
        (3, "wl_display")
    );
}
