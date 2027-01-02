// SPDX-License-Identifier: Apache-2.0

//! The tables the crate compiles, held to the XML they are generated from,
//! apart from the generator (roadmap M22.74): every table each protocol's
//! `interfaces::INTERFACES` lists, as `wayland-backend` reads it at run
//! time, is what `atomos_wayland_scanner::tables::expected` works out from
//! the reader's model of the pinned XML, capped and chosen as its pin says
//! -- names, opcodes in order, signatures with their nullability, the
//! versions messages came in, destructors, and the interfaces of the
//! objects made and named; and the interface versions. This stands beside
//! the contract stage's byte-for-byte check, which holds the files to the
//! generator, not the generator to the XML. The enumeration each argument
//! is typed by, which no table holds, is held the same way: every side file
//! the crate holds, read back from its text, types by the enumerations the
//! model says (`atomos_wayland_scanner::attribution`).

use std::path::Path;

use atomos_wayland_protocols as protocols;
use atomos_wayland_scanner::tables::{Entry, Null, Table, Wire, expected};
use atomos_wayland_scanner::{Side, Source, attribution, pins};
use atomos_wayland_server::bounds::VERSIONS;
use atomos_wayland_server::{
    DISPLAY_ERRORS, WL_CALLBACK_INTERFACE, WL_DISPLAY_INTERFACE, WL_REGISTRY_INTERFACE,
};
use wayland_backend::protocol::{
    ANONYMOUS_INTERFACE, AllowNull, ArgumentType, Interface, MessageDesc, same_interface,
};

/// The most bytes an interface's name and the name of one of its requests
/// or events may take together: the longest subject the server's refusals
/// are held to within the 127 bytes a `wl_display.error` carries (the
/// tests of `atomos-wayland-server`'s client module).
const NAMES_BYTES: usize = 55;

/// Each protocol's module and the tables it compiles.
const COMPILED: &[(&str, &[&Interface])] = &[
    ("wayland", &protocols::wayland::interfaces::INTERFACES),
    ("xdg_shell", &protocols::xdg_shell::interfaces::INTERFACES),
    (
        "ext_idle_notify",
        &protocols::ext_idle_notify::interfaces::INTERFACES,
    ),
    (
        "linux_dmabuf",
        &protocols::linux_dmabuf::interfaces::INTERFACES,
    ),
    (
        "desktop_shell",
        &protocols::desktop_shell::interfaces::INTERFACES,
    ),
    ("text_input", &protocols::text_input::interfaces::INTERFACES),
    ("viewporter", &protocols::viewporter::interfaces::INTERFACES),
    (
        "presentation_time",
        &protocols::presentation_time::interfaces::INTERFACES,
    ),
    (
        "fractional_scale",
        &protocols::fractional_scale::interfaces::INTERFACES,
    ),
    (
        "xdg_activation",
        &protocols::xdg_activation::interfaces::INTERFACES,
    ),
    (
        "ext_session_lock",
        &protocols::ext_session_lock::interfaces::INTERFACES,
    ),
    (
        "security_context",
        &protocols::security_context::interfaces::INTERFACES,
    ),
    (
        "primary_selection",
        &protocols::primary_selection::interfaces::INTERFACES,
    ),
    (
        "ext_data_control",
        &protocols::ext_data_control::interfaces::INTERFACES,
    ),
    (
        "atomos_clipboard_history",
        &protocols::atomos_clipboard_history::interfaces::INTERFACES,
    ),
    (
        "pointer_gestures",
        &protocols::pointer_gestures::interfaces::INTERFACES,
    ),
    ("fifo", &protocols::fifo::interfaces::INTERFACES),
    (
        "commit_timing",
        &protocols::commit_timing::interfaces::INTERFACES,
    ),
    (
        "tearing_control",
        &protocols::tearing_control::interfaces::INTERFACES,
    ),
    (
        "xdg_toplevel_tag",
        &protocols::xdg_toplevel_tag::interfaces::INTERFACES,
    ),
    (
        "xdg_session_management",
        &protocols::xdg_session_management::interfaces::INTERFACES,
    ),
    (
        "single_pixel_buffer",
        &protocols::single_pixel_buffer::interfaces::INTERFACES,
    ),
    (
        "alpha_modifier",
        &protocols::alpha_modifier::interfaces::INTERFACES,
    ),
    (
        "atomos_motion",
        &protocols::atomos_motion::interfaces::INTERFACES,
    ),
    (
        "atomos_keys",
        &protocols::atomos_keys::interfaces::INTERFACES,
    ),
    (
        "pointer_constraints",
        &protocols::pointer_constraints::interfaces::INTERFACES,
    ),
    (
        "relative_pointer",
        &protocols::relative_pointer::interfaces::INTERFACES,
    ),
    (
        "atomos_protected_surface",
        &protocols::atomos_protected_surface::interfaces::INTERFACES,
    ),
    ("tablet", &protocols::tablet::interfaces::INTERFACES),
    ("xdg_dialog", &protocols::xdg_dialog::interfaces::INTERFACES),
];

/// A compiled table, as `wayland-backend` reads it, in the oracle's terms.
fn read(interface: &Interface) -> Table {
    Table {
        name: interface.name.to_owned(),
        version: interface.version,
        requests: interface.requests.iter().map(entry).collect(),
        events: interface.events.iter().map(entry).collect(),
    }
}

fn entry(description: &MessageDesc) -> Entry {
    let null = |null: AllowNull| match null {
        AllowNull::Yes => Null::Yes,
        AllowNull::No => Null::No,
    };
    Entry {
        name: description.name.to_owned(),
        signature: description
            .signature
            .iter()
            .map(|argument| match *argument {
                ArgumentType::Int => Wire::Int,
                ArgumentType::Uint => Wire::Uint,
                ArgumentType::Fixed => Wire::Fixed,
                ArgumentType::Str(allow) => Wire::Str(null(allow)),
                ArgumentType::Object(allow) => Wire::Object(null(allow)),
                ArgumentType::NewId => Wire::NewId,
                ArgumentType::Array => Wire::Array,
                ArgumentType::Fd => Wire::Fd,
            })
            .collect(),
        since: description.since,
        destructor: description.is_destructor,
        child: description
            .child_interface
            .map(|child| child.name.to_owned()),
        objects: description
            .arg_interfaces
            .iter()
            .map(|object| {
                (!same_interface(object, &ANONYMOUS_INTERFACE)).then(|| object.name.to_owned())
            })
            .collect(),
    }
}

/// Each pinned protocol, read, capped and chosen as its pin says.
fn sources() -> Vec<Source> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join(pins::PINS)).expect("the pins read");
    let pinned = pins::read(&text, pins::PINS)
        .unwrap_or_else(|error| panic!("pins: {}", atomos_error::said(&error)));
    pins::sources(&pinned, &root.join(pins::PROTOCOLS))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: M22.74 (the tables are the XML's). Technique: exhaustive over
/// the pinned protocols. Oracle: the reader's model of each pinned XML,
/// capped and chosen as its pin says, through `tables::expected`.
#[test]
fn every_compiled_table_is_what_its_pinned_xml_says() {
    let sources = sources();
    let modules: Vec<&str> = sources
        .iter()
        .map(|source| source.module.as_str())
        .collect();
    assert_eq!(
        modules,
        COMPILED
            .iter()
            .map(|(module, _)| *module)
            .collect::<Vec<_>>(),
        "every pinned protocol's tables, in the pins' order"
    );
    let (mut interfaces, mut messages) = (0, 0);
    for (source, (module, compiled)) in sources.iter().zip(COMPILED) {
        let compiled: Vec<Table> = compiled.iter().map(|table| read(table)).collect();
        let wanted = expected(&source.protocol);
        assert_eq!(compiled.len(), wanted.len(), "{module}'s interfaces");
        for (compiled, wanted) in compiled.iter().zip(&wanted) {
            assert_eq!(compiled, wanted, "{module}");
        }
        interfaces += compiled.len();
        messages += compiled
            .iter()
            .map(|table| table.requests.len() + table.events.len())
            .sum::<usize>();
    }
    // The counts archreview-r33 found by an independent reader: 15
    // protocols; 57 interfaces; 321 messages of the 327 the XML holds, the
    // six left out by text_input's cap at version 1. Line K's
    // primary_selection adds one protocol of 4 interfaces and 14 messages
    // (`grep -c` of `<interface` and of `<request|<event` in its XML). The
    // layer shell's removal (M22.295) takes one protocol of 2 interfaces and
    // the 12 messages its tables held away. The shell's close dialog adds
    // three requests: its window shown to the close dialog, the wait for it
    // and its forced quit; atomos_desktop_shell_v1 traded its `slot` event for the
    // `set_caption` request and added the `captions` event: one message
    // more. ext_data_control, the clipboard history's, adds one protocol of
    // 4 interfaces and 17 messages (`grep -c` as above).
    // atomos_clipboard_history_v1, the history's keeping of a copy past its
    // program, adds one protocol of 1 interface and 3 messages.
    // pointer_gestures adds one protocol of 4 interfaces and 15 messages
    // (`grep -c` as above). Block presentpacing's fifo-v1, commit-timing-v1
    // and tearing-control-v1 add three protocols of 2 interfaces each and
    // 5, 4 and 4 messages (the same `grep -c`). Block windowplaces'
    // xdg-toplevel-tag-v1 and xdg-session-management-v1 add two protocols
    // of 1 and 3 interfaces and 3 and 13 messages. Block uimotionprotocol
    // adds three protocols: single-pixel-buffer (1 interface, 2 messages),
    // alpha-modifier (2, 4) and atomos-motion (2, 4), by the same `grep -c`
    // over their XML. The keys resolved once, `atomos_keys_v1` (M22.488),
    // add one protocol of 2 interfaces and 5 messages. Block pointerlock's
    // pointer-constraints and relative-pointer add two protocols of 3 and 2
    // interfaces and 12 and 4 messages (`grep -c` of `<request|<event` in
    // their XML). The input method's leaving (D-20261227-2016) takes two
    // protocols away: input-method-v2's 4 interfaces and 23 messages and
    // virtual-keyboard-v1's 2 and 5 (the same `grep -c`). The protected
    // surfaces, `atomos_protected_surface_v1` (M22.491), add one protocol of
    // 2 interfaces and 6 messages, by the same `grep -c`. Block
    // inputdevices' tablet-v2 adds one protocol of 9 interfaces and 68
    // messages (the same `grep -c`).
    // Block xdgdialog's xdg-dialog-v1 adds one protocol of 2 interfaces and
    // 5 messages (the same `grep -c`).
    assert_eq!((sources.len(), interfaces, messages), (30, 97, 473));
}

/// Verifies: M22.5 (the tables of `wl_display`, `wl_registry` and
/// `wl_callback` the server serves by itself are `wayland.xml`'s, as the
/// generated ones are). Technique: exhaustive over the three interfaces
/// the server holds tables of its own for. Oracle: the reader's model of
/// the pinned `wayland.xml`, through `tables::expected`, as above.
#[test]
fn the_server_s_own_core_tables_are_what_the_pinned_wayland_xml_says() {
    let sources = sources();
    let wayland = sources
        .iter()
        .find(|source| source.module == "wayland")
        .expect("wayland.xml is pinned");
    let wanted = expected(&wayland.protocol);
    for table in [
        &WL_DISPLAY_INTERFACE,
        &WL_REGISTRY_INTERFACE,
        &WL_CALLBACK_INTERFACE,
    ] {
        let pinned = wanted
            .iter()
            .find(|wanted| wanted.name == table.name)
            .unwrap_or_else(|| panic!("wayland.xml has no interface {}", table.name));
        assert_eq!(&read(table), pinned, "{}", table.name);
    }
}

/// Verifies: M0.830 (the codes a client is ended with are the protocol's).
/// Technique: exhaustive over the codes of `wl_display.error` the server
/// posts. Oracle: the reader's model of the pinned `wayland.xml`: the
/// entries of `wl_display`'s enumeration `error`, names and values, in its
/// order.
#[test]
fn the_server_s_codes_of_wl_display_error_are_what_the_pinned_wayland_xml_says() {
    let sources = sources();
    let wayland = sources
        .iter()
        .find(|source| source.module == "wayland")
        .expect("wayland.xml is pinned");
    let display = wayland
        .protocol
        .interfaces
        .iter()
        .find(|interface| interface.name == "wl_display")
        .expect("wayland.xml has wl_display");
    let error = display
        .enumerations
        .iter()
        .find(|enumeration| enumeration.name == "error")
        .expect("wl_display has its enumeration error");
    let pinned: Vec<(&str, u32)> = error
        .entries
        .iter()
        .map(|entry| (entry.name.as_str(), entry.value))
        .collect();
    assert_eq!(pinned, DISPLAY_ERRORS);
}

/// Verifies: M22.74 (the enumerations arguments are typed by are the
/// XML's). Technique: exhaustive over the side files of the pinned
/// protocols. Oracle: the reader's model of each pinned XML, through
/// `attribution::expected`.
#[test]
fn every_side_file_types_each_argument_by_the_enumeration_its_xml_names() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/generated");
    let (mut files, mut typed) = (0, 0);
    for source in sources() {
        for (side, word) in [(Side::Server, "server"), (Side::Client, "client")] {
            let chosen = source.interfaces.get(&side);
            for interface in &source.protocol.interfaces {
                let path = directory
                    .join(&source.module)
                    .join(word)
                    .join(format!("{}.rs", interface.name));
                let generates = source.sides.contains(&side)
                    && chosen.is_none_or(|chosen| chosen.contains(&interface.name));
                assert_eq!(path.exists(), generates, "{}", path.display());
                if !generates {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("the side file reads");
                let read = attribution::generated(&text, &interface.name).unwrap_or_else(|error| {
                    panic!("{}: {}", path.display(), atomos_error::said(&error))
                });
                assert_eq!(
                    read,
                    attribution::expected(interface, side),
                    "{}",
                    path.display()
                );
                files += 1;
                typed += read.len();
            }
        }
    }
    // Counted apart from the reader, by grep over the side files
    // (`src/generated/*/{server,client}/*.rs` but `mod.rs`): 94 files; 66
    // fields typed `WEnum<..>` and 40 parameters of an enumeration's type,
    // each sent as `WEnum::Value(..)`. The layer shell's removal (M22.295)
    // takes its 4 side files away, with 10 of those fields and 5 of those
    // parameters. ext_data_control adds 8 side files and no such field or
    // parameter: its enumerations are its errors alone. So does
    // atomos_clipboard_history, with 2 side files. pointer_gestures adds 8
    // side files, none of whose arguments is of an enumeration. Block
    // presentpacing's three protocols add 12 side files, with
    // tearing-control's hint typed in 2 fields and sent as one parameter.
    // Block windowplaces' two add 8 side files, with `get_session`'s reason
    // typed in 2 fields (its request's, on either side) and sent as one
    // parameter. Block uimotionprotocol adds 10 side files, two sides of
    // its 5 interfaces, and 2 such fields and 1 such parameter: the motion
    // `atomos_motion_manager_v1.run` names, by the same grep.
    // `atomos_keys_v1` (M22.488) adds 4 side files, with 6 of those fields
    // and 3 of those parameters: its key event's modifiers, consumed
    // modifiers and handling. Block pointerlock's two add 10 side files,
    // with the lifetime of `lock_pointer` and of `confine_pointer` typed in
    // 4 fields (each request's, on either side) and sent as 2 parameters.
    // The input method's leaving takes 12 side files away, with 10 of those
    // fields and 5 of those parameters: the 5 arguments of an enumeration's
    // type input-method-v2's events carry (the content type's hint and
    // purpose, the change's cause, a grabbed key's state and the keymap's
    // format), a field on each side and a parameter on the server's: 62
    // fields and 38 parameters in all. `atomos_protected_surface_v1`
    // (M22.491) adds 4 side files, two sides of its 2 interfaces, and none
    // of those fields or parameters: its requests carry objects alone.
    // tablet-v2 (M22.155, block inputdevices) adds 18 side files, with a
    // tool's type, capability and button state, a tablet's bus, a pad's
    // button state and a ring's and a strip's source typed in 14 fields and
    // sent as 7 parameters: 76 fields and 45 parameters in all.
    // Block xdgdialog's xdg-dialog-v1 adds 4 side files and no such field or
    // parameter: its one enumeration is its error.
    assert_eq!((files, typed), (166, 121));
}

/// Verifies: R22.32. Technique: boundary -- every interface the crate
/// compiles, and each of its requests and events. Oracle: the server's
/// bounds its refusals' words are held to within the 127 bytes a
/// `wl_display.error` carries ([`NAMES_BYTES`],
/// `atomos_wayland_server::bounds::VERSIONS`): no interface's name and one
/// of its messages' take more bytes together, and none is of a higher
/// version.
#[test]
fn every_interface_s_names_and_version_are_within_what_the_server_s_refusals_are_held_to() {
    for (protocol, interfaces) in COMPILED {
        for interface in *interfaces {
            assert!(
                interface.version <= VERSIONS,
                "{protocol}: {} of version {}",
                interface.name,
                interface.version
            );
            for message in interface.requests.iter().chain(interface.events) {
                assert!(
                    interface.name.len() + message.name.len() <= NAMES_BYTES,
                    "{protocol}: {}.{}",
                    interface.name,
                    message.name
                );
            }
        }
    }
}
