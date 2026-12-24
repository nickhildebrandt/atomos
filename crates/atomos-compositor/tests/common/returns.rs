// SPDX-License-Identifier: GPL-3.0-or-later

//! A window's return from the dark, and what the screen shows of it from
//! the first frame after (`atomos_compositor::desktop`'s occlusion, "Drawn
//! anew"). The dark is a kiosk's blanking, on a stepped clock: the one dark
//! a headless session is given -- its screen draws on while the session is
//! away from the front, where a machine's refuses -- and to the desktop
//! the same dark as the session away (`Desktop::darken`).

use atomos_compositor::desktop::SUSPEND_AFTER_US;
use atomos_compositor::headless::Headless;
use atomos_compositor::kiosk::Kiosk;
use atomos_compositor::session::Session;

use super::clock::Stepped;
use super::desktop::held;
use super::keyboard::us;
use super::world::{Told, Window, World, background, drawn, frames, states_of, stepped_headless};

/// `xdg_toplevel.state.suspended`.
const SUSPENDED: u32 = 9;

/// The kernel's number of the left Shift key, which wakes the screen.
const KEY_LEFTSHIFT: u32 = 42;

/// The colour the window draws on its return, ARGB, and as the screen
/// reads it back, RGBA.
const GREEN: u32 = 0xff00_ff00;
const GREEN_READ: [u8; 4] = [0, 0xff, 0, 0xff];

/// The kiosk whose screen goes dark after a second without input.
pub(crate) const DARK_AFTER_A_SECOND: Kiosk = Kiosk {
    administrator_key: None,
    blank_after_us: Some(1_000_000),
};

/// A headless session of the tests' size on a stepped clock, made a
/// kiosk's ([`DARK_AFTER_A_SECOND`]) before any client is served; and the
/// clock.
pub(crate) fn darkening_session() -> (Session<Headless>, Stepped) {
    let (screen, clock) = stepped_headless(320, 240, 60_000);
    let mut session = Session::new(screen, us(), None).expect("a session");
    session.set_kiosk(DARK_AFTER_A_SECOND, clock.now());
    (session, clock)
}

/// Whether the last toplevel configure `told` was told says suspended.
pub(crate) fn told_suspended(told: &Told) -> bool {
    told.toplevel
        .last()
        .is_some_and(|(_, _, states)| states_of(states).contains(&SUSPENDED))
}

/// The client's window shown full screen, as the kiosk configured it,
/// every pixel `pixel`: the window, and its size.
pub(crate) fn shown_full(world: &mut World, pixel: u32) -> (Window, (i32, i32)) {
    let window = world.window();
    let (width, height, _) = super::world::last_configure(world);
    world.show(&window.surface, width, height, pixel);
    assert!(!world.session.is_blanked(), "shown before the dark");
    (window, (width, height))
}

/// The screen of `world` dark until its client's window, nobody seeing it,
/// is told it is suspended after Mutter's delay; then woken by a key, its
/// blanking ended, the window told it is not, and the first frame after
/// the return drawn -- the last the screen holds.
pub(crate) fn dark_until_suspended_and_lit(world: &mut World) {
    world.until_session(Session::is_blanked, "the screen dark");
    world.until(told_suspended, "the window told it is suspended");
    lit(world);
}

/// The dark screen of `world`, its window told it is suspended, woken by
/// a key, its blanking ended, the window told it is not, and the first
/// frame after the return drawn -- the last the screen holds.
pub(crate) fn lit(world: &mut World) {
    let drawn_before = world.session.statistics().drawn();
    world.tap(KEY_LEFTSHIFT);
    assert!(!world.session.is_blanked());
    let now = world.now_us();
    world.session.set_kiosk(Kiosk::default(), now);
    world.until(|told| !told_suspended(told), "the window told it is not");
    world.until_session(
        |session| session.statistics().drawn() > drawn_before,
        "the first frame after the return",
    );
    assert_eq!(
        world.session.statistics().drawn(),
        drawn_before + 1,
        "one frame drawn since the return"
    );
}

/// Holds `window` of `size`, back from the dark, to the greeter's and the
/// lock's rule: the first frame after its return holds no pixel of its old
/// buffer, every pixel of which was `old`, its place the background; a
/// frame it asks for without a buffer is answered, for it to draw; however
/// long it then draws nothing, its old buffer never comes back; and the
/// first buffer it commits is shown.
pub(crate) fn withheld_until_it_draws(
    world: &mut World,
    window: &Window,
    (width, height): (i32, i32),
    old: [u8; 4],
) {
    let pixels = world.session.screen().read().expect("the screen read back");
    let (pixels, _) = pixels.as_chunks::<4>();
    assert!(
        pixels.iter().all(|pixel| *pixel != old),
        "the first frame after the return shows the old buffer"
    );
    assert_eq!(world.pixel(160, 120), background());
    assert!(held(world, window).is_withheld());
    // Asked to draw: its frame is answered though nothing of it is drawn.
    drawn(world, &window.surface);
    // Ten of Mutter's delays later, a frame drawn: still not shown.
    world.reach(world.now_us() + 10 * SUSPEND_AFTER_US);
    let frames_before = frames(&world.session);
    world.session.desktop_mut().redraw();
    world.until_session(
        |session| frames(session) > frames_before,
        "a frame long after, drawn or found unchanged",
    );
    assert_eq!(world.pixel(160, 120), background());
    assert!(held(world, window).is_withheld());
    // Its first buffer since its return is shown.
    world.show(&window.surface, width, height, GREEN);
    assert!(!held(world, window).is_withheld());
    assert_eq!(world.pixel(160, 120), GREEN_READ);
}
