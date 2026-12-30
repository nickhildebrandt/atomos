// SPDX-License-Identifier: GPL-3.0-or-later

//! The keyboard's focus is gained by the person's act alone (the
//! rulebook's R22.88; roadmap M22.7): by an activation token made for it
//! and used before the person's next press, handed before, with or after
//! the window shows; as a dialog of the focused window's own client; by a
//! click or a key of the person's; as the next window after the focused
//! one went -- and never for showing. A window shown on no ground shows
//! beneath the focused one and wants the person's attention; going full
//! screen gains it nothing; behind the lock nothing is focused. A property
//! over random acts of several clients and of the person holds every
//! change of the focus to the one ground of its step.

mod common;

use atomos_compositor::desktop::Ground;
use atomos_wayland_protocols::xdg_activation::client::xdg_activation_v1;
use atomos_wayland_server::Resource as _;
use proptest::prelude::*;

use common::lock::{lock_client, lock_screen, unlock};
use common::world::{Guest, Window, World, keys};

/// The keys and the button the tests press.
const KEY_A: u32 = 30;
const KEY_TAB: u32 = 15;
const KEY_LEFTALT: u32 = 56;
const BTN_LEFT: u32 = 0x110;

/// The windows' colour, ARGB.
const RED: u32 = 0xffff_0000;

/// The size of the property's windows, which none of them changes: a full
/// screen asked for is configured, and the property's clients draw no
/// buffer of it.
const SIZE: (i32, i32) = (60, 40);

/// A window of `world`'s client titled `title`, `width` x `height`, handed a
/// launcher's token before it shows where `launched`, then mapped and
/// drawn.
fn titled_window(
    world: &mut World,
    title: &str,
    (width, height): (i32, i32),
    launched: bool,
) -> Window {
    let window = world.window();
    window.toplevel.set_title(common::wire(title));
    if launched {
        world.launch(&window.surface);
    }
    world.show(&window.surface, width, height, RED);
    window
}

/// The window management's record of the window titled `title`: titles
/// tell the windows of several clients apart, whose protocol ids may be
/// alike.
fn window_titled<'a>(world: &'a World, title: &str) -> &'a atomos_compositor::desktop::Window {
    world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|window| {
            window.location.is_some() && window.toplevel.title().is_some_and(|its| its == title)
        })
        .unwrap_or_else(|| panic!("no window titled {title}"))
}

/// The title of the window with the focus, where one has it.
fn focused(world: &World) -> Option<String> {
    let active = world.session.desktop().active()?;
    world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|window| window.toplevel.wl_surface().id() == *active)
        .and_then(|window| window.toplevel.title().map(String::from))
}

/// The place in the stack of the window titled `title`, from the bottom.
fn stacked(world: &World, title: &str) -> usize {
    world
        .session
        .desktop()
        .windows()
        .iter()
        .position(|window| window.toplevel.title().is_some_and(|its| its == title))
        .unwrap_or_else(|| panic!("no window titled {title}"))
}

/// A second client of `world`, its seat and keyboard bound, nothing heard.
fn seated_guest(world: &mut World) -> Guest {
    let mut guest = world.guest();
    world.as_guest(&mut guest, |world| {
        let _seat = world.seat();
        world.told.take_heard();
    });
    guest
}

/// A token of the launcher's handed back for the window of `surface` by
/// `world`'s client, as an app hands back the token it was started with.
fn token_handed(
    world: &mut World,
    token: &str,
    surface: &wayland_client::protocol::wl_surface::WlSurface,
) {
    let activation: xdg_activation_v1::XdgActivationV1 = world.bind("xdg_activation_v1", 1);
    activation.activate(common::wire(token), surface);
    world.pump();
    world.pump();
}

/// Verifies: R22.88. Technique: scenario. Oracle: specification.
///
/// A token makes its window focused whenever it is handed: before the
/// window shows, which it is focused as; or after, which raises it. Each
/// focus is the token's.
#[test]
fn a_token_handed_before_or_after_its_window_shows_focuses_it() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let before = titled_window(&mut world, "before", (200, 160), true);
    assert_eq!(focused(&world).as_deref(), Some("before"));
    assert_eq!(world.session.desktop().focus_ground(), Some(Ground::Token));
    assert!(!window_titled(&world, "before").attention);
    // Shown with none, it waits beneath; its token, handed after it showed,
    // raises and focuses it.
    let after = titled_window(&mut world, "after", (100, 80), false);
    assert_eq!(focused(&world).as_deref(), Some("before"));
    assert!(window_titled(&world, "after").attention);
    assert!(stacked(&world, "after") < stacked(&world, "before"));
    let token = world.launch_token().expect("the launcher's token");
    token_handed(&mut world, &token, &after.surface);
    assert_eq!(focused(&world).as_deref(), Some("after"));
    assert_eq!(world.session.desktop().focus_ground(), Some(Ground::Token));
    assert!(!window_titled(&world, "after").attention);
    assert!(stacked(&world, "after") > stacked(&world, "before"));
    drop(before);
}

/// Verifies: R22.88. Technique: state-transition. Oracle: specification
/// (R22.88: a token is used before the person's next press).
///
/// A token the person's next press came after focuses nothing, whether its
/// window shows after the press or showed before, and whether the press
/// reached a client or none: the window wants the person's attention, and
/// the keys go on where the person typed them.
#[test]
fn a_token_the_person_s_next_press_came_after_focuses_nothing() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let typed_into = titled_window(&mut world, "typed into", (200, 160), true);
    // A token held back while the person types, then handed as the
    // window shows.
    let token = world.launch_token().expect("the launcher's token");
    world.tap(KEY_A);
    let late = world.window();
    late.toplevel.set_title(common::wire("late"));
    token_handed(&mut world, &token, &late.surface);
    world.show(&late.surface, 100, 80, RED);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    assert!(window_titled(&world, "late").attention);
    // Handed for a window shown already, after the person's press: the
    // same.
    let token = world.launch_token().expect("the launcher's token");
    world.tap(KEY_A);
    world.told.take_heard();
    token_handed(&mut world, &token, &late.surface);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    assert!(window_titled(&world, "late").attention);
    // A press no client hears -- a click on the bare background, far from
    // the two windows centred on the screen -- is the person's next press
    // all the same.
    let token = world.launch_token().expect("the launcher's token");
    world.point(5.0, 700.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.told.take_heard();
    token_handed(&mut world, &token, &late.surface);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    assert!(window_titled(&world, "late").attention);
    // Handed late for the window that has the focus: it keeps it, and
    // wants nothing.
    let token = world.launch_token().expect("the launcher's token");
    world.point(5.0, 700.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    token_handed(&mut world, &token, &typed_into.surface);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    assert!(!window_titled(&world, "typed into").attention);
    world.told.take_heard();
    world.tap(KEY_A);
    assert_eq!(keys(&mut world), ["key 30 pressed", "key 30 released"]);
    assert_eq!(world.session.desktop().focus_ground(), Some(Ground::Token));
}

/// Verifies: R22.88. Technique: partition (a dialog of the window with the
/// focus; of a window of its client without it). Oracle: specification.
///
/// A dialog of the focused window, of its own client, takes the focus as
/// it shows; a dialog of a window that has not the focus does not.
#[test]
fn a_dialog_of_the_focused_window_takes_the_focus_and_one_of_another_does_not() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let unfocused = titled_window(&mut world, "parent unfocused", (200, 160), true);
    let parent = titled_window(&mut world, "parent", (200, 160), true);
    let dialog = world.window();
    dialog.toplevel.set_title(common::wire("dialog"));
    dialog.toplevel.set_parent(Some(&parent.toplevel));
    world.show(&dialog.surface, 80, 60, RED);
    assert_eq!(focused(&world).as_deref(), Some("dialog"));
    assert_eq!(world.session.desktop().focus_ground(), Some(Ground::Dialog));
    let stray = world.window();
    stray.toplevel.set_title(common::wire("stray"));
    stray.toplevel.set_parent(Some(&unfocused.toplevel));
    world.show(&stray.surface, 80, 60, RED);
    assert_eq!(focused(&world).as_deref(), Some("dialog"));
    assert!(window_titled(&world, "stray").attention);
}

/// Verifies: R22.88. Technique: scenario. Oracle: specification.
///
/// A window of another client, shown without the focus, gains no key by
/// going full screen: the keys stay with the window the person typed into.
#[test]
fn a_window_gains_no_key_by_going_full_screen() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _typed_into = titled_window(&mut world, "typed into", (200, 160), true);
    let mut guest = seated_guest(&mut world);
    world.as_guest(&mut guest, |world| {
        let window = titled_window(world, "full screen", (100, 80), false);
        window.toplevel.set_fullscreen(None);
        window.surface.commit();
        world.pump();
        world.until(
            |told| told.configure.is_some(),
            "the full screen's configure",
        );
    });
    world.pump();
    assert!(window_titled(&world, "full screen").fullscreen);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    world.told.take_heard();
    world.tap(KEY_A);
    assert_eq!(keys(&mut world), ["key 30 pressed", "key 30 released"]);
    world.as_guest(&mut guest, |world| {
        assert_eq!(keys(world), Vec::<String>::new());
    });
}

/// Verifies: R22.88, R22.61. Technique: state-transition. Oracle:
/// specification.
///
/// Behind the lock nothing is focused, a token's window neither, nor one
/// a component of the shell asks for: it wants the person's attention, and the unlock gives the keyboard back to the
/// window the person had.
#[test]
fn behind_the_lock_no_window_is_focused_and_the_unlock_gives_back_the_person_s() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _typed_into = titled_window(&mut world, "typed into", (200, 160), true);
    let token = world.launch_token().expect("the launcher's token");
    let mut locker = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut locker);
    let behind = world.window();
    behind.toplevel.set_title(common::wire("behind"));
    token_handed(&mut world, &token, &behind.surface);
    world.show(&behind.surface, 100, 80, RED);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    assert!(window_titled(&world, "behind").attention);
    // A component of the shell's asking for it behind the lock: the same.
    let id = window_titled(&world, "behind").toplevel.wl_surface().id();
    world.session.desktop_mut().focus(&id, Ground::Shell);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    assert!(window_titled(&world, "behind").attention);
    unlock(&mut world, &mut locker);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    assert!(window_titled(&world, "behind").attention);
}

/// What a step of the property does.
#[derive(Debug, Clone)]
enum FocusStep {
    /// The client numbered `client` maps a window: launched with a token
    /// where `launched`, a dialog of its newest window where `dialog`.
    Map {
        client: usize,
        launched: bool,
        dialog: bool,
    },
    /// The window numbered `window` among those open closes.
    Close { window: usize },
    /// The person clicks the middle of the window numbered `window`.
    Click { window: usize },
    /// The person types a key.
    Key,
    /// The person switches to the next window by Alt+Tab.
    Switch,
    /// The window numbered `window` goes full screen.
    FullScreen { window: usize },
}

/// Any act, of one of three clients.
fn any_focus_step() -> impl Strategy<Value = FocusStep> {
    prop_oneof![
        (0_usize..3, any::<bool>(), any::<bool>()).prop_map(|(client, launched, dialog)| {
            FocusStep::Map {
                client,
                launched,
                dialog,
            }
        }),
        (0_usize..8).prop_map(|window| FocusStep::Close { window }),
        (0_usize..8).prop_map(|window| FocusStep::Click { window }),
        Just(FocusStep::Key),
        Just(FocusStep::Switch),
        (0_usize..8).prop_map(|window| FocusStep::FullScreen { window }),
    ]
}

/// A window the property opened: its client's number, its window, its
/// title.
struct Opened {
    client: usize,
    window: Window,
    title: String,
}

/// The world's client is client 0; `guests[n - 1]` client `n`. Runs `act`
/// as client `client`.
fn as_client<T>(
    world: &mut World,
    guests: &mut [Guest],
    client: usize,
    act: impl FnOnce(&mut World) -> T,
) -> T {
    match client.checked_sub(1) {
        None => act(world),
        Some(guest) => world.as_guest(&mut guests[guest], act),
    }
}

/// The title of the window the person's click at `x`, `y` lands on: the
/// topmost application's window shown there.
fn under(world: &World, x: i32, y: i32) -> Option<String> {
    let desktop = world.session.desktop();
    desktop
        .windows()
        .iter()
        .rev()
        .filter(|window| window.part.is_none() && !window.minimised)
        .find(|window| {
            window.location.is_some_and(|at| {
                (at.x..at.x + SIZE.0).contains(&x) && (at.y..at.y + SIZE.1).contains(&y)
            })
        })
        .and_then(|window| window.toplevel.title().map(String::from))
}

/// The clients' windows and what is known of the focus before a step.
struct Property {
    world: World,
    guests: Vec<Guest>,
    opened: Vec<Opened>,
    made: usize,
}

/// The focus before a step: its window's title and its ground.
type Before = (Option<String>, Option<Ground>);

impl Property {
    /// Client `client` maps a window, launched with a token where
    /// `launched`, a dialog of its newest where `dialog`: focused by the
    /// token, or as a dialog of the focused window, or not at all, wanting
    /// the person's attention then.
    fn map(&mut self, (client, launched, dialog): (usize, bool, bool), before: &Before) {
        self.made += 1;
        let title = format!("window {}", self.made);
        let parent = dialog
            .then(|| self.opened.iter().rev().find(|open| open.client == client))
            .flatten();
        let parent_title = parent.map(|open| open.title.clone());
        let parent_toplevel = parent.map(|open| open.window.toplevel.clone());
        let window = as_client(&mut self.world, &mut self.guests, client, |world| {
            let window = world.window();
            window.toplevel.set_title(common::wire(&title));
            window.toplevel.set_parent(parent_toplevel.as_ref());
            if launched {
                world.launch(&window.surface);
            }
            world.show(&window.surface, SIZE.0, SIZE.1, RED);
            window
        });
        self.world.pump();
        let expected = if launched {
            Some(Ground::Token)
        } else if parent_title.is_some() && parent_title == before.0 {
            Some(Ground::Dialog)
        } else {
            None
        };
        if let Some(ground) = expected {
            assert_eq!(focused(&self.world), Some(title.clone()));
            assert_eq!(self.world.session.desktop().focus_ground(), Some(ground));
        } else {
            assert_eq!(focused(&self.world), before.0, "a map alone");
            assert_eq!(self.world.session.desktop().focus_ground(), before.1);
            assert!(window_titled(&self.world, &title).attention);
        }
        self.opened.push(Opened {
            client,
            window,
            title,
        });
    }

    /// The window numbered `window` among those open closes: the focus
    /// handed on where it had it, kept where it had not.
    fn close(&mut self, window: usize, before: &Before) {
        if self.opened.is_empty() {
            return;
        }
        let open = self.opened.remove(window % self.opened.len());
        as_client(&mut self.world, &mut self.guests, open.client, |world| {
            open.window.toplevel.destroy();
            open.window.xdg_surface.destroy();
            open.window.surface.destroy();
            world.pump();
        });
        self.world.until_session(
            |session| {
                !session
                    .desktop()
                    .windows()
                    .iter()
                    .any(|held| held.toplevel.title().is_some_and(|its| its == *open.title))
            },
            "the window gone",
        );
        if before.0.as_deref() == Some(open.title.as_str()) {
            let ground = self.world.session.desktop().focus_ground();
            assert!(
                ground == Some(Ground::Succession) || ground.is_none(),
                "{ground:?}"
            );
        } else {
            assert_eq!(focused(&self.world), before.0);
        }
    }

    /// The person clicks the middle of the window numbered `window`: the
    /// window under the click takes the focus.
    fn click(&mut self, window: usize) {
        if self.opened.is_empty() {
            return;
        }
        let at = window_titled(&self.world, &self.opened[window % self.opened.len()].title)
            .location
            .expect("shown");
        let (x, y) = (at.x + SIZE.0 / 2, at.y + SIZE.1 / 2);
        let clicked = under(&self.world, x, y);
        self.world.point(f64::from(x), f64::from(y));
        self.world.button(BTN_LEFT, true);
        self.world.button(BTN_LEFT, false);
        self.world.pump();
        assert_eq!(focused(&self.world), clicked);
        assert_eq!(
            self.world.session.desktop().focus_ground(),
            Some(Ground::Input)
        );
    }

    /// The window numbered `window` goes full screen: the focus stays.
    fn full_screen(&mut self, window: usize, before: &Before) {
        if self.opened.is_empty() {
            return;
        }
        let open = &self.opened[window % self.opened.len()];
        as_client(&mut self.world, &mut self.guests, open.client, |world| {
            open.window.toplevel.set_fullscreen(None);
            world.pump();
        });
        self.world.pump();
        assert_eq!(focused(&self.world), before.0);
        assert_eq!(self.world.session.desktop().focus_ground(), before.1);
    }
}

/// Applies `acts` to a desktop of three clients, and holds every change of
/// the focus to the ground of its step: a map focuses its window by a
/// token or as a dialog of the focused window alone, and changes nothing
/// else; a close of the focused window hands it on, of another changes
/// nothing; a click focuses the window under it; a key, and full screen,
/// change nothing.
fn focus_follows_the_person(acts: &[FocusStep]) {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let guests = vec![seated_guest(&mut world), seated_guest(&mut world)];
    let mut property = Property {
        world,
        guests,
        opened: Vec::new(),
        made: 0,
    };
    for act in acts {
        let before = (
            focused(&property.world),
            property.world.session.desktop().focus_ground(),
        );
        match act.clone() {
            FocusStep::Map {
                client,
                launched,
                dialog,
            } => property.map((client, launched, dialog), &before),
            FocusStep::Close { window } => property.close(window, &before),
            FocusStep::Click { window } => property.click(window),
            FocusStep::Key => {
                property.world.tap(KEY_A);
                assert_eq!(focused(&property.world), before.0, "{act:?}");
                assert_eq!(property.world.session.desktop().focus_ground(), before.1);
            }
            FocusStep::Switch => {
                property.world.key(KEY_LEFTALT, true);
                property.world.tap(KEY_TAB);
                property.world.key(KEY_LEFTALT, false);
                property.world.pump();
                if focused(&property.world) != before.0 {
                    assert_eq!(
                        property.world.session.desktop().focus_ground(),
                        Some(Ground::Input)
                    );
                }
            }
            FocusStep::FullScreen { window } => property.full_screen(window, &before),
        }
        // The window with the focus never wants the person's attention.
        if let Some(title) = focused(&property.world) {
            assert!(!window_titled(&property.world, &title).attention, "{title}");
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: R22.88. Technique: property. Oracle: specification (each
    /// step's ground).
    #[test]
    fn every_change_of_the_focus_has_the_ground_of_its_step(
        acts in proptest::collection::vec(any_focus_step(), 1..14),
    ) {
        focus_follows_the_person(&acts);
    }
}
