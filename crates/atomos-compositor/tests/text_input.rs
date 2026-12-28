// SPDX-License-Identifier: GPL-3.0-or-later

//! Text input on a session that serves no input method (D-20261227-2016,
//! decision 0222 as amended; no screen keyboard in 1.0, D-20261227-2253-8):
//! a password field of either text-input version has its keys composed by
//! the compositor's composer alone; the layouts of the Greek, Ukrainian
//! and Bulgarian alphabets type their letters; and no client, of any role,
//! is offered a global of an input method or a virtual keyboard, the
//! session serving it on as before.

mod common;

use atomos_compositor::input::keyboard::Keyboard;
use atomos_compositor::session::Session;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::text_input::client::zwp_text_input_manager_v3::ZwpTextInputManagerV3;
use atomos_wayland_protocols::text_input::client::zwp_text_input_v3::{
    ContentHint, ContentPurpose,
};

use common::keyboard;
use common::world::{HEIGHT, Told, WIDTH, World, stepped_headless};

/// The kernel's numbers of the keys the tests press: A, E, and the Menu
/// key, the tests' keyboards' compose key.
const KEY_A: u32 = 30;
const KEY_E: u32 = 18;
const KEY_COMPOSE: u32 = 127;

/// The globals of the protocols that left with the input method.
const REMOVED: [&str; 2] = [
    "zwp_input_method_manager_v2",
    "zwp_virtual_keyboard_manager_v1",
];

/// A world on `keyboard`.
fn on(keyboard: Keyboard) -> World {
    let (screen, clock) = stepped_headless(WIDTH, HEIGHT, 60_000);
    World::serving_stepped(
        Session::new(screen, keyboard, None).expect("a session"),
        clock,
    )
}

/// `world`'s client seated, its keys resolved, with a window shown and
/// focused; what it heard so far taken.
fn resolving(world: &mut World) {
    let (_seat, keyboard, _pointer) = world.seat();
    let _resolving = world.resolving(&keyboard);
    let _window = world.shown(40, 30, 0xff00_ff00);
    let _ = world.told.take_heard();
}

/// The lines `world`'s client heard since the last call, taken.
fn heard(world: &mut World) -> Vec<String> {
    world.pump();
    world.told.take_heard()
}

/// What the presses among `lines` typed, in order: the text of each
/// resolved key told before a press.
fn typed(lines: &[String]) -> String {
    lines
        .iter()
        .zip(lines.iter().skip(1))
        .filter(|(_, next)| next.ends_with(" pressed"))
        .filter_map(|(line, _)| line.strip_prefix("resolved "))
        .filter_map(|line| {
            let quoted = &line[line.find('"')?..];
            quoted
                .strip_prefix('"')?
                .strip_suffix('"')
                .map(str::to_owned)
        })
        .collect()
}

/// The globals among `told`'s that left with the input method.
fn removed_offered(told: &Told) -> Vec<String> {
    told.globals
        .iter()
        .map(|(_, interface, _)| interface.clone())
        .filter(|interface| REMOVED.contains(&interface.as_str()))
        .collect()
}

/// Verifies: decision 0222 as amended (a password field composed without
/// anything beside the composer). Technique: equivalence partitioning --
/// a password field of text-input version 1 and of version 2. Oracle: the
/// compose table of `en_US.UTF-8` (`<Multi_key> <a> <e>` gives U+00E6) and
/// `zwp_text_input_v3`: no text is sent to a field, only its focus.
#[test]
fn a_password_field_s_keys_are_composed_by_the_compositor_alone() {
    for version in [1, 2] {
        let mut world = on(keyboard::de());
        let (seat, keyboard, _pointer) = world.seat();
        let _resolving = world.resolving(&keyboard);
        let _window = world.shown(40, 30, 0xff00_ff00);
        let manager: ZwpTextInputManagerV3 = world.bind("zwp_text_input_manager_v3", version);
        let input = manager.get_text_input(&seat, &world.handle(), ());
        world.until(
            |told| {
                told.heard
                    .iter()
                    .any(|line| line.starts_with("text enter "))
            },
            "the text input entered",
        );
        input.enable();
        input.set_content_type(ContentHint::HIDDEN_TEXT, ContentPurpose::Password);
        input.commit();
        let _ = heard(&mut world);
        for key in [KEY_COMPOSE, KEY_A, KEY_E] {
            world.tap(key);
        }
        let lines = heard(&mut world);
        assert_eq!(typed(&lines), "\u{e6}", "version {version}: {lines:?}");
        assert!(
            lines.contains(&String::from(
                "resolved 18 0x65 0x65 0x0 0x0 composer \"\u{e6}\""
            )),
            "version {version}: {lines:?}"
        );
        // The field is told its keys, and nothing else: no text comes from
        // anything but the composer.
        let other: Vec<&String> = lines
            .iter()
            .filter(|line| line.starts_with("text "))
            .collect();
        assert!(other.is_empty(), "version {version}: {other:?}");
    }
}

/// Verifies: D-20261227-2016 (the 25 languages, none of which needs an
/// input method: Greek, Ukrainian and Bulgarian are typed by their
/// layouts). Technique: equivalence partitioning -- one layout of each
/// alphabet's. Oracle: xkeyboard-config's symbols: the key of A is
/// `Greek_alpha` on `gr`, `Cyrillic_ef` on `ua` and `Cyrillic_softsign` on
/// `bg`'s default, BDS.
#[test]
fn the_greek_ukrainian_and_bulgarian_layouts_type_their_letters() {
    for (layout, letter) in [("gr", "\u{3b1}"), ("ua", "\u{444}"), ("bg", "\u{44c}")] {
        let mut world = on(keyboard::of_layout(layout));
        resolving(&mut world);
        world.tap(KEY_A);
        let lines = heard(&mut world);
        assert_eq!(typed(&lines), letter, "{layout}: {lines:?}");
    }
}

/// Verifies: D-20261227-2016 and D-20261227-2253-8 (what serves an input
/// method or a virtual keyboard leaves). Technique: equivalence
/// partitioning -- an ordinary client and the shell's parts. Oracle: the
/// registry each is offered: neither global, the text input's still; and
/// the session goes on serving the client that looked for them.
#[test]
fn no_client_of_any_role_is_offered_an_input_method_or_a_virtual_keyboard() {
    let mut world = World::new(60_000);
    assert_eq!(
        removed_offered(&world.told),
        Vec::<String>::new(),
        "an ordinary client"
    );
    assert!(
        world
            .told
            .globals
            .iter()
            .any(|(_, interface, _)| interface == "zwp_text_input_manager_v3"),
        "{:?}",
        world.told.globals
    );
    for role in [
        ShellRole::Panel,
        ShellRole::Overview,
        ShellRole::Switcher,
        ShellRole::CloseDialog,
        ShellRole::Launcher,
    ] {
        let shell = world.shell(role);
        assert_eq!(
            removed_offered(&shell.told),
            Vec::<String>::new(),
            "{role:?}"
        );
    }
    // The client that found neither is served on: its window is shown.
    let (_seat, _keyboard, _pointer) = world.seat();
    let _window = world.shown(40, 30, 0xff00_ff00);
}
