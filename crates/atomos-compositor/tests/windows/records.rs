// SPDX-License-Identifier: GPL-3.0-or-later

//! What the frame record keeps of a window: the fall of a
//! window's rate named by its application, and a window destroyed or gone
//! with its client let go of at once.

use atomos_compositor::desktop::WindowNumber;

use super::common;
use super::common::desktop::held;
use super::common::world::World;
use super::{GREEN, RED};

/// The causes, and the application named, of the `frame-rate-fell`
/// records `world`'s session said.
fn rates_fallen(world: &mut World) -> Vec<(String, Option<String>)> {
    world
        .session
        .take_records()
        .into_iter()
        .filter(|record| record.message == &atomos_journal::message::compositor::FRAME_RATE_FELL)
        .map(|record| {
            (
                record.field("ATOMOS_CAUSE").unwrap_or("none").to_owned(),
                record.field("ATOMOS_APP_ID").map(str::to_owned),
            )
        })
        .collect()
}

#[test]
fn a_window_that_gives_its_frames_slower_is_named_by_its_application_as_the_rate_s_fall() {
    // A game's window draws at the refresh for two seconds: each frame
    // committed as the one before is shown. That is no drop -- the breaker
    // of what follows.
    let mut world = World::new(60_000);
    let game = world.window();
    game.toplevel.set_app_id(common::wire("org.example.Game"));
    let start = world.now_us();
    let mut frame = 0_u32;
    while world.now_us() < start + 2_000_000 {
        world.show(
            &game.surface,
            64,
            48,
            if frame % 2 == 0 { RED } else { GREEN },
        );
        frame += 1;
    }
    assert!(frame > 100, "{frame} frames drawn");
    assert_eq!(rates_fallen(&mut world), []);
    // Then a frame every 50 ms: 20 a second, while the compositor shows
    // each at its first blank.
    let slowed = world.now_us();
    let mut said = Vec::new();
    while said.is_empty() && world.now_us() < slowed + 2_000_000 {
        world.reach(world.now_us() + 50_000);
        world.show(
            &game.surface,
            64,
            48,
            if frame % 2 == 0 { RED } else { GREEN },
        );
        frame += 1;
        said = rates_fallen(&mut world);
    }
    assert_eq!(
        said,
        [(
            String::from("client"),
            Some(String::from("org.example.Game"))
        )]
    );
    // Found within the second the rate fell in.
    assert!(
        world.now_us() - slowed <= 1_100_000,
        "{} us",
        world.now_us() - slowed
    );
}

/// Verifies: M7.75. Technique: state-transition. Oracle: specification --
/// the coordinator's ruling of 2026-12-26: what the frame record keeps of
/// a window lives as long as the window, and of a client as long as the
/// client.
///
/// A window destroyed, and a client gone with its window alive as one that
/// crashed, leave the frame record in the dispatch that ends them.
#[test]
fn a_window_destroyed_or_gone_with_its_client_leaves_the_frame_record_at_once() {
    let mut world = World::new(60_000);
    let ours = world.shown(64, 48, RED);
    world.show(&ours.surface, 64, 48, GREEN);
    let our_number = held(&world, &ours).number;
    let mut guest = world.guest();
    let theirs = world.as_guest(&mut guest, |world| {
        let theirs = world.shown(48, 32, GREEN);
        world.show(&theirs.surface, 48, 32, RED);
        theirs
    });
    let numbers = |world: &World| -> Vec<WindowNumber> {
        let mut numbers: Vec<WindowNumber> = world
            .session
            .desktop()
            .windows()
            .iter()
            .map(|window| window.number)
            .collect();
        numbers.sort_unstable();
        numbers
    };
    let both = numbers(&world);
    assert_eq!(both.len(), 2, "{both:?}");
    assert!(both.contains(&our_number), "{both:?}");
    assert_eq!(world.session.frame_record().windows_held(), both);
    // Ours destroyed by its client: the record holds the guest's alone.
    ours.toplevel.destroy();
    ours.xdg_surface.destroy();
    ours.surface.destroy();
    world.until_session(
        |session| session.desktop().windows().len() == 1,
        "our window destroyed",
    );
    let theirs_number: Vec<WindowNumber> = both
        .iter()
        .copied()
        .filter(|number| *number != our_number)
        .collect();
    assert_eq!(numbers(&world), theirs_number);
    assert_eq!(world.session.frame_record().windows_held(), theirs_number);
    // The guest's client goes with its window alive.
    drop(theirs);
    drop(guest);
    world.until_session(
        |session| session.desktop().windows().is_empty(),
        "the guest's window gone with its client",
    );
    assert_eq!(world.session.frame_record().windows_held(), []);
}
