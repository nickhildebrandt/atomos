// SPDX-License-Identifier: Apache-2.0
//
// From wayland-backend 0.3.17's `core_interfaces.rs` by Elinor Berger and
// the wayland-rs contributors, under the MIT licence (ATTRIBUTION.md).

//! The tables of the three interfaces of `wayland.xml` the server serves
//! itself, rather than a handler: `wl_display`, `wl_registry` and the
//! `wl_callback` of `wl_display.sync`. Their names are the protocol's, and
//! the protocol's crate's generated tables of the same names are the same
//! interfaces to every comparison (`same_interface` compares names).

use wayland_backend::protocol::{
    ANONYMOUS_INTERFACE, AllowNull, ArgumentType, Interface, MessageDesc,
};

/// `wl_display`'s `error` code: an object that does not exist.
pub(crate) const INVALID_OBJECT: u32 = 0;
/// `wl_display`'s `error` code: a request malformed, or not of the object.
pub(crate) const INVALID_METHOD: u32 = 1;
/// `wl_display`'s `error` code: the server keeps no more for the client.
pub(crate) const NO_MEMORY: u32 = 2;
/// `wl_display`'s `error` code: the server failed in itself.
pub(crate) const IMPLEMENTATION: u32 = 3;

/// The id of every client's `wl_display`.
pub(crate) const DISPLAY_ID: u32 = 1;

/// `wl_display.error`'s opcode.
pub(crate) const DISPLAY_ERROR: u16 = 0;
/// `wl_display.delete_id`'s opcode.
pub(crate) const DISPLAY_DELETE_ID: u16 = 1;
/// `wl_display.sync`'s opcode.
pub(crate) const DISPLAY_SYNC: u16 = 0;
/// `wl_display.get_registry`'s opcode.
pub(crate) const DISPLAY_GET_REGISTRY: u16 = 1;
/// `wl_registry.global`'s opcode.
pub(crate) const REGISTRY_GLOBAL: u16 = 0;
/// `wl_registry.global_remove`'s opcode.
pub(crate) const REGISTRY_GLOBAL_REMOVE: u16 = 1;
/// `wl_callback.done`'s opcode.
pub(crate) const CALLBACK_DONE: u16 = 0;

/// `wl_display`, version 1.
pub static WL_DISPLAY_INTERFACE: Interface = Interface {
    name: "wl_display",
    version: 1,
    requests: &[
        MessageDesc {
            name: "sync",
            signature: &[ArgumentType::NewId],
            since: 1,
            is_destructor: false,
            child_interface: Some(&WL_CALLBACK_INTERFACE),
            arg_interfaces: &[],
        },
        MessageDesc {
            name: "get_registry",
            signature: &[ArgumentType::NewId],
            since: 1,
            is_destructor: false,
            child_interface: Some(&WL_REGISTRY_INTERFACE),
            arg_interfaces: &[],
        },
    ],
    events: &[
        MessageDesc {
            name: "error",
            signature: &[
                ArgumentType::Object(AllowNull::No),
                ArgumentType::Uint,
                ArgumentType::Str(AllowNull::No),
            ],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[&ANONYMOUS_INTERFACE],
        },
        MessageDesc {
            name: "delete_id",
            signature: &[ArgumentType::Uint],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[],
        },
    ],
    c_ptr: None,
};

/// `wl_registry`, version 1: its `bind` makes an object of the interface
/// its string names, which no table can say.
pub static WL_REGISTRY_INTERFACE: Interface = Interface {
    name: "wl_registry",
    version: 1,
    requests: &[MessageDesc {
        name: "bind",
        signature: &[
            ArgumentType::Uint,
            ArgumentType::Str(AllowNull::No),
            ArgumentType::Uint,
            ArgumentType::NewId,
        ],
        since: 1,
        is_destructor: false,
        child_interface: None,
        arg_interfaces: &[],
    }],
    events: &[
        MessageDesc {
            name: "global",
            signature: &[
                ArgumentType::Uint,
                ArgumentType::Str(AllowNull::No),
                ArgumentType::Uint,
            ],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[],
        },
        MessageDesc {
            name: "global_remove",
            signature: &[ArgumentType::Uint],
            since: 1,
            is_destructor: false,
            child_interface: None,
            arg_interfaces: &[],
        },
    ],
    c_ptr: None,
};

/// `wl_callback`, version 1.
pub static WL_CALLBACK_INTERFACE: Interface = Interface {
    name: "wl_callback",
    version: 1,
    requests: &[],
    events: &[MessageDesc {
        name: "done",
        signature: &[ArgumentType::Uint],
        since: 1,
        is_destructor: true,
        child_interface: None,
        arg_interfaces: &[],
    }],
    c_ptr: None,
};
