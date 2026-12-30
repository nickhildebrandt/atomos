// SPDX-License-Identifier: GPL-3.0-or-later

//! What is typed while an opening of the overview awaits its component
//! (`atomos_compositor::desktop`'s `ready`; roadmap M22.738) is the
//! component's alone: a question of the protected dialog shown meanwhile,
//! the lock, the session leaving the front, the compositor holding the
//! keyboard and the overview left each drop what was held; none of it
//! reaches another surface, what is typed into a question is the
//! question's, and no key or modifier is left held anywhere.

use std::collections::{BTreeMap, BTreeSet};

use atomos_compositor::desktop::OVERVIEW_AWAITED_US;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::xdg_shell::client::{
    xdg_popup, xdg_positioner, xdg_surface, xdg_wm_base,
};
use proptest::prelude::*;
use wayland_client::protocol::{wl_seat, wl_surface};

use super::common::lock::{Locker, lock_client, lock_screen, unlock};
use super::common::world::{Guest, Window, World, heard_by, id};
use super::{Daemon, KEY_A, KEY_D, KEY_LEFTMETA, KEY_S, RED, question};

/// Linux's code of the left Shift key.
const KEY_LEFTSHIFT: u32 = 42;

/// Linux's code of the Return key.
const KEY_ENTER: u32 = 28;

/// Linux's code of the pointer's left button.
const LEFT_BUTTON: u32 = 0x110;

/// The overview's component connected, its seat bound and its window
/// configured but not drawn: as GTK's is between its start and its first
/// frame.
fn component_undrawn(world: &mut World) -> (Guest, Window) {
    let mut guest = world.shell(ShellRole::Overview);
    let window = world.as_guest(&mut guest, |world| {
        let _seat = world.seat();
        world.window()
    });
    (guest, window)
}

/// The overview's component undrawn ([`component_undrawn`]), and the
/// overview opened by Super, which awaits it.
fn overview_awaited(world: &mut World) -> (Guest, Window) {
    let component = component_undrawn(world);
    world.tap(KEY_LEFTMETA);
    let desktop = world.session.desktop();
    assert!(desktop.is_overview_shown() && desktop.has_overview_component());
    component
}

/// A menu of the application's `window`, its client's `seat` bound, that
/// takes the keyboard by a grab asked with the serial of the last key the
/// client was told went down: its surface and what it is made of.
fn menu_grabbing(
    world: &mut World,
    window: &Window,
    seat: &wl_seat::WlSeat,
) -> (
    wl_surface::WlSurface,
    xdg_surface::XdgSurface,
    xdg_popup::XdgPopup,
    xdg_positioner::XdgPositioner,
) {
    let serial = world.told.pressed.expect("a key told to the application");
    let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
    let handle = world.handle();
    let positioner = wm_base.create_positioner(&handle, ());
    positioner.set_size(20, 10);
    positioner.set_anchor_rect(5, 5, 1, 1);
    positioner.set_anchor(xdg_positioner::Anchor::TopLeft);
    positioner.set_gravity(xdg_positioner::Gravity::BottomRight);
    let surface = world.bare();
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let popup = xdg_surface.get_popup(Some(&window.xdg_surface), &positioner, &handle, ());
    popup.grab(seat, serial);
    world.told.configure = None;
    surface.commit();
    world.until(|told| told.configure.is_some(), "the menu's configure");
    let configure = world.told.configure.take().expect("a serial");
    xdg_surface.ack_configure(configure);
    world.show(&surface, 20, 10, 0xff00_ff00);
    assert!(
        world
            .session
            .desktop()
            .popups()
            .iter()
            .any(|popup| popup.grab.is_some())
    );
    (surface, xdg_surface, popup, positioner)
}

/// The component of `guest` draws its `window`: its first picture.
fn reveal_component(world: &mut World, guest: &mut Guest, window: &Window) {
    world.as_guest(guest, |world| {
        world.show(&window.surface, 320, 240, 0x0000_0000);
    });
}

/// A question of `daemon`'s opened as `cookie`, its window shown and a
/// frame showing it presented: it has the keyboard.
fn question_presented(world: &mut World, daemon: &mut Daemon, cookie: &str) -> (Guest, Window) {
    let stream = daemon.open(world, cookie);
    let shown = question(world, stream);
    world.until_session(
        |session| session.desktop().awaits_prompt_frame().is_none(),
        "the question's first frame presented",
    );
    shown
}

/// The lines of `heard` of the keyboard's entries and keys.
fn keyboard_lines(heard: &[String]) -> Vec<&str> {
    heard
        .iter()
        .filter(|line| line.starts_with("keyboard enter ") || line.starts_with("key "))
        .map(String::as_str)
        .collect()
}

/// Verifies: R18.6, R21.7, M22.738. Technique: scenario. Oracle:
/// specification (what the question, the application and the component
/// hear).
///
/// A question shown while the overview awaits its component hears none of
/// what was typed for the search -- Shift+A, and a Return still held as it
/// shows, let go after --: its entry names no key, and only what is typed
/// into it reaches it; the component, shown meanwhile, hears none of it
/// either, and takes the keyboard afresh once the question goes.
#[test]
fn a_question_shown_while_the_overview_awaits_its_component_hears_nothing_typed_for_it() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _app = world.shown(60, 40, RED);
    let mut daemon = Daemon::attended(&mut world);
    let (mut component, overview) = overview_awaited(&mut world);
    world.pump();
    world.told.take_heard();
    for (code, pressed) in [
        (KEY_LEFTSHIFT, true),
        (KEY_A, true),
        (KEY_A, false),
        (KEY_LEFTSHIFT, false),
        (KEY_ENTER, true),
    ] {
        world.key(code, pressed);
    }
    let (mut dialog, window) = question_presented(&mut world, &mut daemon, "q1");
    world.key(KEY_ENTER, false);
    world.tap(KEY_S);
    reveal_component(&mut world, &mut component, &overview);
    let heard = heard_by(&mut world, &mut dialog);
    assert_eq!(
        keyboard_lines(&heard),
        [
            format!("keyboard enter {} []", id(&window.surface)).as_str(),
            "key 31 pressed",
            "key 31 released"
        ],
        "{heard:?}"
    );
    assert!(
        heard
            .iter()
            .filter(|line| line.starts_with("modifiers "))
            .all(|line| line.starts_with("modifiers 0 ")),
        "{heard:?}"
    );
    world.pump();
    let heard = world.told.take_heard();
    assert!(keyboard_lines(&heard).is_empty(), "{heard:?}");
    let heard = heard_by(&mut world, &mut component);
    assert!(keyboard_lines(&heard).is_empty(), "{heard:?}");
    // The question gone, the keyboard is the component's, afresh.
    daemon.end(&mut world, "q1");
    world.tap(KEY_D);
    let heard = heard_by(&mut world, &mut component);
    assert_eq!(
        keyboard_lines(&heard),
        [
            format!("keyboard enter {} []", id(&overview.surface)).as_str(),
            "key 32 pressed",
            "key 32 released"
        ],
        "{heard:?}"
    );
}

/// Verifies: R18.6, R21.7, M22.751. Technique: scenario. Oracle:
/// specification (what the question, the component and the application
/// hear).
///
/// A click held for the overview's component -- made while the opening
/// awaits it, over the window beneath -- is dropped as a question takes
/// the keyboard, as the keys are (the coordinator's addendum, 2026-12-29:
/// a held click is handed only to the target it was made on, never to a
/// prompt that came meanwhile): neither the question, nor the component
/// shown after, nor the window beneath hears its press or its release.
#[test]
fn a_click_held_as_a_question_comes_reaches_no_one() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _app = world.shown(60, 40, RED);
    let mut daemon = Daemon::attended(&mut world);
    let (mut component, overview) = overview_awaited(&mut world);
    world.pump();
    world.told.take_heard();
    world.point(30.0, 20.0);
    world.button(LEFT_BUTTON, true);
    world.button(LEFT_BUTTON, false);
    let (mut dialog, _window) = question_presented(&mut world, &mut daemon, "q1");
    reveal_component(&mut world, &mut component, &overview);
    let clicked = |heard: &[String]| heard.iter().any(|line| line.starts_with("button "));
    let heard = heard_by(&mut world, &mut dialog);
    assert!(!clicked(&heard), "{heard:?}");
    let heard = heard_by(&mut world, &mut component);
    assert!(!clicked(&heard), "{heard:?}");
    world.pump();
    let heard = world.told.take_heard();
    assert!(!clicked(&heard), "{heard:?}");
}

/// Verifies: R21.7, M22.738. Technique: scenario. Oracle: specification
/// (what the lock screen, the application and the component hear).
///
/// The lock engaged while the overview awaits its component: the lock
/// screen hears none of what was typed for the search -- A still held as
/// it locks, let go after, S and Return --, its entry names no key, and
/// what is typed on it is its own; the component, shown after, hears
/// nothing.
#[test]
fn the_lock_engaged_while_the_overview_awaits_its_component_hears_nothing_typed_for_it() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _app = world.shown(60, 40, RED);
    let (mut component, overview) = overview_awaited(&mut world);
    world.pump();
    world.told.take_heard();
    world.key(KEY_A, true);
    world.tap(KEY_S);
    world.tap(KEY_ENTER);
    let mut locker = lock_client(&mut world);
    let surface = lock_screen(&mut world, &mut locker);
    assert!(!world.session.desktop().is_overview_shown());
    world.key(KEY_A, false);
    world.tap(KEY_D);
    reveal_component(&mut world, &mut component, &overview);
    let heard = heard_by(&mut world, &mut locker.guest);
    assert_eq!(
        keyboard_lines(&heard),
        [
            format!("keyboard enter {} []", id(&surface)).as_str(),
            "key 32 pressed",
            "key 32 released"
        ],
        "{heard:?}"
    );
    let heard = heard_by(&mut world, &mut component);
    assert!(keyboard_lines(&heard).is_empty(), "{heard:?}");
    // The application has the keyboard a moment as the lock leaves the
    // overview, before it engages: an entry naming no key, and no key.
    world.pump();
    let heard = world.told.take_heard();
    assert!(
        keyboard_lines(&heard)
            .iter()
            .all(|line| line.starts_with("keyboard enter ") && line.ends_with(" []")),
        "{heard:?}"
    );
}

/// Verifies: R21.7, M22.738. Technique: state-transition (keys held across
/// the overview left while its component is awaited). Oracle:
/// specification (what the application hears, its modifiers among it).
///
/// A key and Shift pressed while the overview awaits its component, let go
/// once it is left, leave nothing held: the application takes the keyboard
/// afresh -- no key in its entry, Shift in the modifiers it is told anew
/// --, hears neither release, is told Shift let go by its modifiers, and
/// hears the key when it is pressed again.
#[test]
fn keys_held_as_the_overview_is_left_while_its_component_is_awaited_are_held_nowhere() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let app = world.shown(60, 40, RED);
    let (_component, _overview) = overview_awaited(&mut world);
    world.pump();
    world.told.take_heard();
    world.key(KEY_LEFTSHIFT, true);
    world.key(KEY_A, true);
    world.session.desktop_mut().set_overview(false);
    world.key(KEY_A, false);
    world.key(KEY_LEFTSHIFT, false);
    world.tap(KEY_A);
    world.pump();
    let heard = world.told.take_heard();
    let told: Vec<String> = heard
        .iter()
        .filter_map(|line| {
            if line.starts_with("modifiers ") {
                // The modifiers held down, the first of the four numbers.
                Some(line.split(' ').take(2).collect::<Vec<_>>().join(" "))
            } else if line.starts_with("keyboard enter ") || line.starts_with("key ") {
                Some(line.clone())
            } else {
                None
            }
        })
        .collect();
    assert_eq!(
        told,
        [
            format!("keyboard enter {} []", id(&app.surface)),
            "modifiers 1".to_owned(),
            "modifiers 0".to_owned(),
            "key 30 pressed".to_owned(),
            "key 30 released".to_owned(),
        ],
        "{heard:?}"
    );
}

/// Verifies: M22.738. Technique: boundary-value (the event that fills the
/// 512 held). Oracle: specification (what the component hears).
///
/// Typing past what is held for the component while the overview awaits
/// it -- a client of the keyboard's own, typing on no one's behalf --
/// drops all that was held: the component, once shown, hears none of it,
/// and its entry names no key; what is typed after reaches it.
#[test]
fn typing_past_what_is_held_for_the_overview_s_component_drops_all_of_it() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _app = world.shown(60, 40, RED);
    let (mut component, overview) = overview_awaited(&mut world);
    // 257 taps, 514 events: the 512th fills the room held, and all of it
    // is dropped with it.
    for _ in 0..257 {
        world.tap(KEY_A);
    }
    reveal_component(&mut world, &mut component, &overview);
    world.tap(KEY_S);
    let heard = heard_by(&mut world, &mut component);
    assert_eq!(
        keyboard_lines(&heard),
        [
            format!("keyboard enter {} []", id(&overview.surface)).as_str(),
            "key 31 pressed",
            "key 31 released"
        ],
        "{heard:?}"
    );
}

/// The key lines of `heard`, a key's code and whether it went down or up.
fn key_lines(heard: &[String]) -> Vec<&str> {
    heard
        .iter()
        .filter(|line| line.starts_with("key "))
        .map(String::as_str)
        .collect()
}

/// Verifies: R21.7, M22.738. Technique: state-transition (an opening
/// awaiting its component while a menu's grab keeps the keyboard). Oracle:
/// specification (what the menu's client hears).
///
/// A key the menu was told went down before Super, held while the overview
/// opens and awaits its component -- the menu keeping the keyboard, as a
/// grab does --, goes up in the menu: nothing held is dropped onto it, and
/// no key it holds is taken from it.
#[test]
fn a_key_held_in_a_menu_as_an_opening_awaits_the_component_goes_up_in_the_menu() {
    let mut world = World::new(60_000);
    let (seat, _keyboard, _pointer) = world.seat();
    let app = world.shown(60, 40, RED);
    let (_component, _overview) = component_undrawn(&mut world);
    world.tap(KEY_D);
    let _menu = menu_grabbing(&mut world, &app, &seat);
    world.pump();
    world.told.take_heard();
    world.key(KEY_A, true);
    world.tap(KEY_LEFTMETA);
    let desktop = world.session.desktop();
    assert!(desktop.is_overview_shown() && desktop.has_overview_component());
    world.key(KEY_A, false);
    world.pump();
    let heard = world.told.take_heard();
    assert_eq!(
        key_lines(&heard),
        [
            "key 30 pressed",
            "key 125 pressed",
            "key 125 released",
            "key 30 released"
        ],
        "{heard:?}"
    );
    assert!(
        heard.iter().all(|line| !line.starts_with("keyboard ")),
        "{heard:?}"
    );
}

/// Verifies: R18.6, R21.7, M22.738. Technique: state-transition (the shell
/// opens the overview while a question has the keyboard). Oracle:
/// specification (what the question hears).
///
/// A key held in a question as the shell opens the overview, which awaits
/// its component, goes up in the question: the opening takes nothing the
/// question holds, and its client repeats no key.
#[test]
fn a_key_held_in_a_question_as_the_shell_opens_the_overview_goes_up_in_the_question() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _app = world.shown(60, 40, RED);
    let mut daemon = Daemon::attended(&mut world);
    let (_component, _overview) = component_undrawn(&mut world);
    let (mut dialog, _window) = question_presented(&mut world, &mut daemon, "q1");
    heard_by(&mut world, &mut dialog);
    world.key(KEY_A, true);
    world.session.desktop_mut().set_overview(true);
    let desktop = world.session.desktop();
    assert!(desktop.is_overview_shown() && desktop.has_overview_component());
    world.key(KEY_A, false);
    let heard = heard_by(&mut world, &mut dialog);
    assert_eq!(
        key_lines(&heard),
        ["key 30 pressed", "key 30 released"],
        "{heard:?}"
    );
    assert!(
        heard.iter().all(|line| !line.starts_with("keyboard ")),
        "{heard:?}"
    );
}

/// A turn of [`no_surface_hears_a_key_pressed_before_it_held_the_keyboard`].
#[derive(Debug, Clone, Copy)]
enum Turn {
    /// The key of this code pressed where it is up, let go where it is
    /// down.
    Key(u32),
    /// Super pressed and let go: the overview opened or left, where the
    /// compositor takes it.
    Super,
    /// The shell asks for the overview, whatever has the keyboard.
    Show,
    /// The shell leaves the overview.
    Close,
    /// The component draws its first picture.
    Reveal,
    /// The opening's wait reaches its end ([`OVERVIEW_AWAITED_US`]).
    Late,
    /// A question shown, where none is and the session is in front.
    Ask,
    /// The question shown ended.
    Answer,
    /// The session locked, its lock screen shown.
    Lock,
    /// The session unlocked.
    Unlock,
    /// The session left the front of its seat.
    Leave,
    /// The session back in front.
    Return,
    /// The compositor takes the keyboard, as its switcher does.
    Hold,
    /// The compositor lets the keyboard go.
    LetGo,
    /// The application, with the keyboard, opens a menu that takes it by a
    /// grab, asked with a key it was just told of.
    Menu,
}

/// The turns drawn: a key more often than anything else.
fn wait_turn() -> impl Strategy<Value = Turn> {
    prop_oneof![
        8 => prop_oneof![
            Just(KEY_LEFTSHIFT),
            Just(KEY_A),
            Just(KEY_S),
            Just(KEY_ENTER)
        ]
        .prop_map(Turn::Key),
        3 => Just(Turn::Super),
        1 => Just(Turn::Show),
        1 => Just(Turn::Close),
        2 => Just(Turn::Reveal),
        1 => Just(Turn::Late),
        2 => Just(Turn::Ask),
        1 => Just(Turn::Answer),
        1 => Just(Turn::Lock),
        1 => Just(Turn::Unlock),
        1 => Just(Turn::Leave),
        1 => Just(Turn::Return),
        1 => Just(Turn::Hold),
        1 => Just(Turn::LetGo),
        2 => Just(Turn::Menu),
    ]
}

/// Who hears the keyboard, of the clients of the property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Hearer {
    /// The application, its menus among it, which had the keyboard first.
    Application,
    /// The overview's component.
    Component,
    /// The question shown at this place of the questions asked.
    Question(usize),
    /// The lock client at this place of those that locked the session.
    Lock(usize),
}

/// The last press of a key.
#[derive(Debug, Clone, Copy)]
struct Press {
    /// The turn it was pressed at.
    at: usize,
    /// The opening it was typed for, by its number, where it was typed
    /// while what is typed was held for the component: the opening
    /// awaiting it, the keyboard the overview's ever since.
    held: Option<usize>,
    /// Whether it was so and the component then took the keyboard, nothing
    /// else having taken it: the component hears it, and nobody else.
    handed: bool,
}

/// What a client was told of the keyboard since it last entered.
#[derive(Debug, Default)]
struct KeyboardView {
    /// The turn it last entered at, while it has the keyboard.
    entered: Option<usize>,
    /// The keys it holds down.
    down: BTreeSet<u32>,
    /// The last modifiers it was told.
    modifiers: Option<String>,
}

/// What the compositor shows of itself after a turn, read through its
/// public interface: what decides who has the keyboard, beside what the
/// turns themselves did.
#[derive(Debug, Clone, Copy, Default)]
struct KeyboardFacts {
    /// Whether the overview is shown.
    overview: bool,
    /// Whether the session is locked.
    locked: bool,
    /// Whether a menu holds a grab.
    menu: bool,
}

/// A session with the overview's component connected but undrawn, played
/// turn by turn, what each client hears judged after each.
#[expect(
    clippy::struct_excessive_bools,
    reason = "the model is the facts the compositor decides the keyboard's owner by, each one so or not"
)]
struct Waited {
    /// The session, the application its client.
    world: World,
    /// The application's seat.
    seat: wl_seat::WlSeat,
    /// The application's window.
    app: Window,
    /// The application's menus, kept.
    menus: Vec<(
        wl_surface::WlSurface,
        xdg_surface::XdgSurface,
        xdg_popup::XdgPopup,
        xdg_positioner::XdgPositioner,
    )>,
    /// The login daemon's end of the questions' connection.
    daemon: Daemon,
    /// The overview's component, and its window.
    component: (Guest, Window),
    /// Every question asked, by its place, with its window.
    questions: Vec<(Guest, Window)>,
    /// Every lock client, by its place.
    lockers: Vec<Locker>,
    /// The turn played last.
    turn: usize,
    /// What the compositor showed after it.
    seen: KeyboardFacts,
    /// Whether an opening awaits the component.
    awaiting: bool,
    /// The number of the last opening that awaited the component.
    opening: usize,
    /// Whether what is typed is held for the component.
    holding: bool,
    /// The key lines the component is to hear as it takes the keyboard,
    /// what was typed while held, in order.
    held_lines: Vec<String>,
    /// Whether the session is away from the front.
    away: bool,
    /// Whether the compositor holds the keyboard.
    held_by_compositor: bool,
    /// Whether the component drew its first picture.
    revealed: bool,
    /// The question shown, by its place.
    question: Option<usize>,
    /// The lock client whose lock holds the session, by its place.
    lock: Option<usize>,
    /// The keys down.
    down: BTreeSet<u32>,
    /// Each key's last press.
    presses: BTreeMap<u32, Press>,
    /// The keys pressed in the turn, each with who had the keyboard then.
    pressed: Vec<(u32, Option<Hearer>)>,
    /// What each client was told of the keyboard.
    views: BTreeMap<Hearer, KeyboardView>,
}

impl Waited {
    /// An application with the keyboard, the overview's component
    /// connected and undrawn, and a login daemon's connection.
    fn start() -> Self {
        let mut world = World::new(60_000);
        let (seat, _keyboard, _pointer) = world.seat();
        let app = world.shown(60, 40, RED);
        let daemon = Daemon::attended(&mut world);
        let component = component_undrawn(&mut world);
        world.pump();
        world.told.take_heard();
        let mut views = BTreeMap::new();
        views.insert(
            Hearer::Application,
            KeyboardView {
                entered: Some(0),
                ..KeyboardView::default()
            },
        );
        Self {
            world,
            seat,
            app,
            menus: Vec::new(),
            daemon,
            component,
            questions: Vec::new(),
            lockers: Vec::new(),
            turn: 0,
            seen: KeyboardFacts::default(),
            awaiting: false,
            opening: 0,
            holding: false,
            held_lines: Vec::new(),
            away: false,
            held_by_compositor: false,
            revealed: false,
            question: None,
            lock: None,
            down: BTreeSet::new(),
            presses: BTreeMap::new(),
            pressed: Vec::new(),
            views,
        }
    }

    /// Whether the keyboard is the overview's, as the compositor decides
    /// it: no question shown, the session in front, the compositor not
    /// holding it, unlocked, no menu's grab, and the overview shown.
    const fn overview_s(&self) -> bool {
        self.question.is_none()
            && !self.held_by_compositor
            && !self.away
            && !self.seen.locked
            && !self.seen.menu
            && self.seen.overview
    }

    /// Who has the keyboard, as the compositor decides it: a question
    /// first, nobody while away or held by the compositor, the lock screen,
    /// the application's menu, the component while the overview shows and
    /// it showed, the application once the overview is left.
    fn owner(&self) -> Option<Hearer> {
        if !self.away
            && let Some(question) = self.question
        {
            Some(Hearer::Question(question))
        } else if self.held_by_compositor || self.away {
            None
        } else if self.seen.locked {
            self.lock.map(Hearer::Lock)
        } else if self.seen.menu {
            Some(Hearer::Application)
        } else if self.seen.overview {
            self.revealed.then_some(Hearer::Component)
        } else {
            Some(Hearer::Application)
        }
    }

    /// What the compositor shows now.
    fn see(&self) -> KeyboardFacts {
        let desktop = self.world.session.desktop();
        KeyboardFacts {
            overview: desktop.is_overview_shown(),
            locked: desktop.is_locked(),
            menu: desktop
                .popups()
                .iter()
                .any(|popup| popup.grab.is_some() && popup.location.is_some()),
        }
    }

    /// Plays `turn`, and judges what every client heard.
    fn play(&mut self, turn: Turn) {
        self.turn += 1;
        let awaiting = self.awaiting;
        let mut revealed = false;
        match turn {
            Turn::Key(code) => self.key(code),
            Turn::Super => {
                self.key(KEY_LEFTMETA);
                self.key(KEY_LEFTMETA);
            }
            Turn::Reveal => revealed = self.reveal(),
            other => self.change(other),
        }
        let seen = self.see();
        if !self.seen.overview && seen.overview && !self.revealed {
            // An opening that awaits the component: what is typed is held
            // for it where the keyboard is the overview's.
            self.awaiting = true;
            self.opening += 1;
            self.held_lines.clear();
        }
        self.seen = seen;
        if !seen.overview || revealed {
            self.awaiting = false;
        }
        if self.awaiting && !self.world.session.desktop().has_overview_component() {
            // The wait's end, reached by the clock.
            self.awaiting = false;
        }
        let handing = revealed && self.holding;
        if handing {
            for press in self.presses.values_mut() {
                if press.held == Some(self.opening) {
                    press.handed = true;
                }
            }
        }
        let heard = self.listen(awaiting || self.awaiting);
        if handing {
            self.handed_in_order(&heard);
        }
        self.holding = self.awaiting && self.overview_s() && (self.holding || !awaiting);
    }

    /// The component draws its first picture, where it has not: whether
    /// it did now.
    fn reveal(&mut self) -> bool {
        if self.revealed {
            return false;
        }
        let (guest, window) = &mut self.component;
        reveal_component(&mut self.world, guest, window);
        self.revealed = true;
        true
    }

    /// Plays `turn`, neither a key nor the component's picture, where it
    /// can be played now.
    fn change(&mut self, turn: Turn) {
        match turn {
            Turn::Show => self.world.session.desktop_mut().set_overview(true),
            Turn::Close => self.world.session.desktop_mut().set_overview(false),
            Turn::Late if self.awaiting => {
                let due = self.world.now_us() + OVERVIEW_AWAITED_US;
                self.world.session.advance(due).expect("a turn of the loop");
                self.world.pump();
            }
            Turn::Ask if self.question.is_none() && !self.away => {
                let place = self.questions.len();
                let shown =
                    question_presented(&mut self.world, &mut self.daemon, &format!("q{place}"));
                self.questions.push(shown);
                self.question = Some(place);
            }
            Turn::Answer if self.question.is_some() => {
                let place = self.question.take().unwrap_or_default();
                self.daemon.end(&mut self.world, &format!("q{place}"));
                self.gone(Hearer::Question(place));
            }
            Turn::Lock if self.lock.is_none() && !self.away => {
                let mut locker = lock_client(&mut self.world);
                let _surface = lock_screen(&mut self.world, &mut locker);
                self.lock = Some(self.lockers.len());
                self.lockers.push(locker);
                // Every question ends at the lock.
                if let Some(place) = self.question.take() {
                    self.gone(Hearer::Question(place));
                }
            }
            Turn::Unlock if !self.away => {
                if let Some(place) = self.lock.take() {
                    unlock(&mut self.world, &mut self.lockers[place]);
                    self.gone(Hearer::Lock(place));
                }
            }
            Turn::Leave if !self.away => {
                let time = self.time();
                self.world.session.desktop_mut().set_in_front(false, time);
                self.away = true;
            }
            Turn::Return if self.away => {
                let time = self.time();
                self.world.session.desktop_mut().set_in_front(true, time);
                self.away = false;
            }
            Turn::Hold if !self.held_by_compositor => {
                self.world.session.desktop_mut().hold_keyboard(true);
                self.held_by_compositor = true;
            }
            Turn::LetGo if self.held_by_compositor => {
                self.world.session.desktop_mut().hold_keyboard(false);
                self.held_by_compositor = false;
            }
            Turn::Menu if self.owner() == Some(Hearer::Application) && !self.seen.menu => {
                self.key(KEY_D);
                self.key(KEY_D);
                let menu = menu_grabbing(&mut self.world, &self.app, &self.seat);
                self.menus.push(menu);
            }
            _ => {}
        }
    }

    /// The client `hearer` gone or its surfaces: its connection ended by
    /// the session, or its lock destroyed, what it held goes with it, told
    /// nothing more.
    fn gone(&mut self, hearer: Hearer) {
        self.views.remove(&hearer);
    }

    /// The session's clock now, in milliseconds as input times are.
    fn time(&self) -> u32 {
        u32::try_from(self.world.now_us() / 1000).unwrap_or(0)
    }

    /// The key `code` pressed where it is up, let go where it is down.
    fn key(&mut self, code: u32) {
        let line = if self.down.remove(&code) {
            self.world.key(code, false);
            let held = self
                .presses
                .get(&code)
                .is_some_and(|press| press.held == Some(self.opening));
            (held && self.holding).then(|| format!("key {code} released"))
        } else {
            self.down.insert(code);
            self.presses.insert(
                code,
                Press {
                    at: self.turn,
                    held: self.holding.then_some(self.opening),
                    handed: false,
                },
            );
            // Return is the compositor's while the overview shows with no
            // component to take it, its wait over: it chooses a window.
            let taken = code == KEY_ENTER
                && self.seen.overview
                && !self.revealed
                && !self.awaiting
                && self.question.is_none()
                && !self.seen.locked;
            if !self.holding && !taken {
                self.pressed.push((code, self.owner()));
            }
            self.world.key(code, true);
            self.holding.then(|| format!("key {code} pressed"))
        };
        self.held_lines.extend(line);
    }

    /// Judges what every client heard in the turn -- in the wait, while
    /// `waiting`, every entry naming no key --, and that whoever had the
    /// keyboard heard each key pressed in it but Super, which the
    /// compositor may take; what each heard, by client.
    fn listen(&mut self, waiting: bool) -> Vec<(Hearer, Vec<String>)> {
        self.world.pump();
        let mut heard = vec![(Hearer::Application, self.world.told.take_heard())];
        heard.push((
            Hearer::Component,
            heard_by(&mut self.world, &mut self.component.0),
        ));
        for (place, (guest, _)) in self.questions.iter_mut().enumerate() {
            heard.push((Hearer::Question(place), heard_by(&mut self.world, guest)));
        }
        for (place, locker) in self.lockers.iter_mut().enumerate() {
            heard.push((
                Hearer::Lock(place),
                heard_by(&mut self.world, &mut locker.guest),
            ));
        }
        for (hearer, lines) in &heard {
            let view = self.views.entry(*hearer).or_default();
            for line in lines {
                heard_rightly(
                    view,
                    &self.presses,
                    &self.down,
                    self.turn,
                    waiting,
                    *hearer,
                    line,
                );
            }
        }
        for (code, owner) in std::mem::take(&mut self.pressed) {
            let line = format!("key {code} pressed");
            if code != KEY_LEFTMETA
                && let Some(owner) = owner
            {
                assert!(
                    heard
                        .iter()
                        .any(|(hearer, lines)| *hearer == owner && lines.contains(&line)),
                    "{owner:?} has the keyboard and did not hear {line}: {heard:?}"
                );
            }
        }
        heard
    }

    /// Judges that the component, which took the keyboard as it showed,
    /// heard what was held for it -- `heard`, by client --, all of it, in
    /// order.
    fn handed_in_order(&self, heard: &[(Hearer, Vec<String>)]) {
        let component = heard
            .iter()
            .find(|(hearer, _)| *hearer == Hearer::Component)
            .map_or_default(|(_, lines)| key_lines(lines));
        assert_eq!(
            component, self.held_lines,
            "the component did not hear what was held for it, in order"
        );
    }

    /// Lets every key down go, and judges that no client with the keyboard
    /// is left holding a key or a modifier.
    fn let_all_go(&mut self) {
        let down: Vec<u32> = self.down.iter().copied().collect();
        for code in down {
            self.play(Turn::Key(code));
        }
        for (hearer, view) in &self.views {
            if view.entered.is_some() {
                assert!(view.down.is_empty(), "{hearer:?} holds {:?}", view.down);
                assert!(
                    view.modifiers
                        .as_ref()
                        .is_none_or(|modifiers| modifiers.starts_with("modifiers 0 ")),
                    "{hearer:?} holds {:?}",
                    view.modifiers
                );
            }
        }
    }
}

/// Judges `line`, heard by `hearer` in the turn `turn` -- in the wait
/// while `waiting` --, against what it was told before (`view`, brought up
/// to date), each key's last press and the keys `down`: a key held for the
/// component reaches it alone, once handed on; no other key reaches a
/// client but as it is pressed, after the client took the keyboard; an
/// entry names only keys down, none held for the component, none at all in
/// the wait; and a key goes up only where it went down.
fn heard_rightly(
    view: &mut KeyboardView,
    presses: &BTreeMap<u32, Press>,
    down: &BTreeSet<u32>,
    turn: usize,
    waiting: bool,
    hearer: Hearer,
    line: &str,
) {
    if let Some(entered) = line.strip_prefix("keyboard enter ") {
        let listed = entered
            .split_once(' ')
            .map_or("", |(_, keys)| keys)
            .trim_matches(['[', ']']);
        let keys: BTreeSet<u32> = listed
            .split(", ")
            .filter(|key| !key.is_empty())
            .map(|key| key.parse().expect("a code"))
            .collect();
        assert!(
            !waiting || keys.is_empty(),
            "{hearer:?} entered in the wait with keys held before it held the keyboard: {line}"
        );
        for key in &keys {
            assert!(
                down.contains(key)
                    && presses
                        .get(key)
                        .is_none_or(|press| press.held.is_none() || press.handed),
                "{hearer:?} entered with {key}, held for the component or up: {line}"
            );
        }
        *view = KeyboardView {
            entered: Some(turn),
            down: keys,
            modifiers: None,
        };
    } else if line.starts_with("keyboard leave ") {
        *view = KeyboardView::default();
    } else if let Some(key) = line.strip_prefix("key ") {
        let (code, state) = key.split_once(' ').expect("a code and a state");
        let code: u32 = code.parse().expect("a code");
        let entered = view
            .entered
            .unwrap_or_else(|| panic!("{hearer:?} heard {line} without the keyboard"));
        let press = presses
            .get(&code)
            .unwrap_or_else(|| panic!("{hearer:?} heard {line} of a key never pressed"));
        if press.held.is_some() {
            assert!(
                press.handed && (state != "pressed" || hearer == Hearer::Component),
                "{hearer:?} heard {line}, typed for the overview's component"
            );
        } else if state == "pressed" {
            assert!(
                press.at == turn && press.at >= entered,
                "{hearer:?} heard {line}, pressed at turn {} before it held the keyboard at turn \
                 {entered}, in turn {turn}",
                press.at
            );
        }
        if state == "pressed" {
            view.down.insert(code);
        } else {
            assert!(
                view.down.remove(&code),
                "{hearer:?} heard {line} of a key it did not hold"
            );
        }
    } else if line.starts_with("modifiers ") {
        view.modifiers = Some(line.to_owned());
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R18.6, R21.7, M22.738. Technique: property. Oracle:
    /// invariant.
    ///
    /// Over sequences of keys pressed and let go, Super, the shell opening
    /// and leaving the overview, the component's first picture, the wait's
    /// end, questions shown and ended, the lock and its end, the session
    /// leaving the front and coming back, the compositor holding the
    /// keyboard and letting it go, and a menu holding it by a grab: no
    /// surface ever gets a key that was pressed before it held the keyboard
    /// -- held for the overview's component, or in the wait, where no entry
    /// names a key --, but the component the keys held for it, which it
    /// gets as it takes the keyboard, all of them, in order, where nothing
    /// else took the keyboard meanwhile; whoever holds the keyboard hears
    /// each key pressed then; a key goes up only where it went down; and
    /// once every key is let go, no client with the keyboard holds a key or
    /// a modifier.
    #[test]
    fn no_surface_hears_a_key_pressed_before_it_held_the_keyboard(
        turns in prop::collection::vec(wait_turn(), 1..16),
    ) {
        let mut waited = Waited::start();
        for turn in turns {
            waited.play(turn);
        }
        waited.let_all_go();
    }
}
