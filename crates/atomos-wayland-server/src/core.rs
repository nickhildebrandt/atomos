// SPDX-License-Identifier: Apache-2.0

//! Follows `wayland-backend`: `src/core_interfaces.rs`; the codes and opcodes
//! the server answers by are set beside the tables.
//!
//! The tables of the three interfaces of `wayland.xml` the server serves
//! itself, rather than a handler: `wl_display`, `wl_registry` and the
//! `wl_callback` of `wl_display.sync`. Their names are the protocol's, and
//! the protocol's crate's generated tables of the same names are the same
//! interfaces to every comparison (`same_interface` compares names). They
//! are written here, not generated: the protocols' crate, where generated
//! code alone stands, depends on this one. So each is held to the pinned
//! XML by that crate's test of its tables, message by message, as its
//! generated tables are (`tests/tables.rs`), and the codes of
//! `wl_display.error` to the XML's entries the same way; each opcode here
//! is held to the name of its message in the table (the tests below).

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

/// The codes of `wl_display.error` the server posts, each beside the name
/// of its entry in `wayland.xml`: every code the server ends a client with.
pub const DISPLAY_ERRORS: [(&str, u32); 4] = [
    ("invalid_object", INVALID_OBJECT),
    ("invalid_method", INVALID_METHOD),
    ("no_memory", NO_MEMORY),
    ("implementation", IMPLEMENTATION),
];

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

#[cfg(test)]
mod tests {
    use super::{
        CALLBACK_DONE, DISPLAY_DELETE_ID, DISPLAY_ERROR, DISPLAY_GET_REGISTRY, DISPLAY_ID,
        DISPLAY_SYNC, MessageDesc, REGISTRY_GLOBAL, REGISTRY_GLOBAL_REMOVE, WL_CALLBACK_INTERFACE,
        WL_DISPLAY_INTERFACE, WL_REGISTRY_INTERFACE,
    };

    /// The name of the message `opcode` is of in `messages`, or none.
    fn named(messages: &[MessageDesc], opcode: u16) -> Option<&'static str> {
        messages
            .get(usize::from(opcode))
            .map(|message| message.name)
    }

    /// Verifies: M0.830. Technique: exhaustive -- every opcode the server
    /// answers or reads by. Oracle: the held tables: each opcode is the
    /// place of its message, by name, in its interface's table, which
    /// `tests/tables.rs` of the protocols' crate holds to `wayland.xml`.
    #[test]
    fn every_opcode_is_the_place_of_its_message_in_the_held_table() {
        let events = [
            (&WL_DISPLAY_INTERFACE, DISPLAY_ERROR, "error"),
            (&WL_DISPLAY_INTERFACE, DISPLAY_DELETE_ID, "delete_id"),
            (&WL_REGISTRY_INTERFACE, REGISTRY_GLOBAL, "global"),
            (
                &WL_REGISTRY_INTERFACE,
                REGISTRY_GLOBAL_REMOVE,
                "global_remove",
            ),
            (&WL_CALLBACK_INTERFACE, CALLBACK_DONE, "done"),
        ];
        for (interface, opcode, name) in events {
            assert_eq!(
                named(interface.events, opcode),
                Some(name),
                "{}",
                interface.name
            );
        }
        let requests = [
            (&WL_DISPLAY_INTERFACE, DISPLAY_SYNC, "sync"),
            (&WL_DISPLAY_INTERFACE, DISPLAY_GET_REGISTRY, "get_registry"),
        ];
        for (interface, opcode, name) in requests {
            assert_eq!(
                named(interface.requests, opcode),
                Some(name),
                "{}",
                interface.name
            );
        }
        assert_eq!(DISPLAY_ID, 1, "the display is the client's first object");
    }
}
