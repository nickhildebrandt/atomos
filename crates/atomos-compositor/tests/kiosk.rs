// SPDX-License-Identifier: GPL-3.0-or-later

//! A kiosk's session, headless, with its program's client: one client
//! served at a time, its window full screen from its first configure and
//! kept so whatever it asks, a dialog over it, every key the desktop keeps
//! reaching the program, the administrator's chord asking logind for the
//! login prompt's console, the screen blanked for want of input and woken by
//! input that reaches nobody, and the first frame of each connection
//! said.

mod common;

use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::Instant;

use atomos_compositor::desktop::{Desktop, Suspension};
use atomos_compositor::headless::Headless;
use atomos_compositor::kiosk::Kiosk;
use atomos_compositor::paint::View;
use atomos_compositor::session::{Error, Head, Rendered, Screen, Session};
use atomos_journal::Priority;
use atomos_journal::message::Message;
use atomos_journal::message::compositor::{
    COMPOSITOR_CLIENT_NOT_SERVED, COMPOSITOR_KIOSK_CLIENT_REFUSED, COMPOSITOR_KIOSK_FIRST_FRAME,
    COMPOSITOR_KIOSK_PROGRAM_CONNECTED, COMPOSITOR_KIOSK_PROGRAM_LEFT, COMPOSITOR_SCREEN_NOT_OFF,
    COMPOSITOR_SCREEN_OFF, COMPOSITOR_SCREEN_ON, COMPOSITOR_SESSION_AWAY,
    COMPOSITOR_SESSION_IN_FRONT, COMPOSITOR_SWITCH_NOT_MADE,
};
use atomos_testkit::timeout::Timeout;
use atomos_wayland::socket::Accepted;
use atomos_wayland_protocols::xdg_shell::client::{xdg_toplevel, xdg_wm_base};
use wayland_client::protocol::wl_compositor;
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_server::Resource as _;

use common::clock::Stepped;
use common::desktop::{held as record, server_id};
use common::keyboard::us;
use common::logind::{Bus, Keeping, LogindStandIn, seat, system_bus};
use common::world::{
    FULLSCREEN, HEIGHT, Told, WIDTH, Window, World, heard, id, keys, last_configure,
    pressed_together, states_of, stepped_headless,
};

/// `xdg_toplevel`'s state `suspended`.
const SUSPENDED: u32 = 9;

/// The kernel's key numbers the tests press.
const KEY_ESC: u32 = 1;
const KEY_TAB: u32 = 15;
const KEY_LEFTCTRL: u32 = 29;
const KEY_A: u32 = 30;
const KEY_LEFTALT: u32 = 56;
const KEY_F2: u32 = 60;
const KEY_F4: u32 = 62;
const KEY_F12: u32 = 88;
const KEY_LEFTMETA: u32 = 125;
/// The left button.
const BTN_LEFT: u32 = 0x110;

/// A pixel of the windows, ARGB.
const GREY: u32 = 0xff80_8080;

/// A headless screen of the tests' size, on a stepped clock of its own,
/// and the clock.
fn screen_of_the_tests_size() -> (Headless, Stepped) {
    stepped_headless(WIDTH, HEIGHT, 60_000)
}

/// A kiosk's session of `kiosk` with no seat, and its program's client.
fn kiosk(kiosk: Kiosk) -> World {
    let (screen, clock) = screen_of_the_tests_size();
    let session = Session::new(screen, us(), None).expect("a session");
    World::kiosk_stepped(session, kiosk, clock)
}

/// The window of `window` as the session holds it: its place, and whether
/// it is minimised.
fn held<S: Screen>(world: &World<S>, window: &Window) -> (Option<(i32, i32)>, bool) {
    let found = world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|held| held.toplevel.wl_surface().id().protocol_id() == id(&window.surface))
        .expect("the window held");
    (found.location.map(|at| (at.x, at.y)), found.minimised)
}

/// A request of a window's client, asked of its toplevel on a seat.
type Ask = dyn Fn(&xdg_toplevel::XdgToplevel, &WlSeat);

/// Every configure since `before` answered and its new size drawn.
fn acknowledged_and_shown(world: &mut World, window: &Window, before: usize) {
    world.until(|told| told.toplevel.len() > before, "the configure");
    let serial = world.told.configure.take().expect("a serial");
    window.xdg_surface.ack_configure(serial);
    let (width, height, _) = last_configure(world);
    world.show(&window.surface, width, height, GREY);
}

#[test]
fn a_kiosk_s_window_fills_the_screen_from_its_first_configure_and_stays_so() {
    let mut world = kiosk(Kiosk::default());
    let (seat, _keyboard, _pointer) = world.seat();
    let window = world.window();
    let first = world.told.toplevel.first().expect("the first configure");
    assert_eq!(
        (first.0, first.1),
        (
            i32::try_from(WIDTH).expect("a width"),
            i32::try_from(HEIGHT).expect("a height")
        )
    );
    assert!(states_of(&first.2).contains(&FULLSCREEN), "{first:?}");
    // Told it may ask for nothing: whatever it asks, it stays as it is.
    assert!(
        world.told.capabilities.is_empty(),
        "{:?}",
        world.told.capabilities
    );
    let full = (
        i32::try_from(WIDTH).expect("a width"),
        i32::try_from(HEIGHT).expect("a height"),
        true,
    );
    world.show(&window.surface, full.0, full.1, GREY);
    assert_eq!(held(&world, &window), (Some((0, 0)), false));
    // A press, so that a move or a resize has a serial to be asked with.
    world.point(10.0, 10.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let serial = world.told.pressed.expect("a press told");
    let asks: [(&str, &Ask); 8] = [
        ("unset full screen", &|toplevel, _| {
            toplevel.unset_fullscreen();
        }),
        ("maximise", &|toplevel, _| toplevel.set_maximized()),
        ("unmaximise", &|toplevel, _| toplevel.unset_maximized()),
        ("full screen", &|toplevel, _| toplevel.set_fullscreen(None)),
        ("minimise", &|toplevel, _| toplevel.set_minimized()),
        ("move", &move |toplevel, seat| toplevel.move_(seat, serial)),
        ("resize", &move |toplevel, seat| {
            toplevel.resize(seat, serial, xdg_toplevel::ResizeEdge::BottomRight);
        }),
        ("window menu", &move |toplevel, seat| {
            toplevel.show_window_menu(seat, serial, 5, 5);
        }),
    ];
    for (what, ask) in asks {
        let before = world.told.toplevel.len();
        ask(&window.toplevel, &seat);
        world.pump();
        if world.told.toplevel.len() > before {
            // Answered with the window as it is.
            assert_eq!(last_configure(&world), full, "{what}");
            acknowledged_and_shown(&mut world, &window, before);
        }
        // Dragged after a move or a resize: nothing follows the pointer.
        world.point(200.0, 150.0);
        assert_eq!(held(&world, &window), (Some((0, 0)), false), "{what}");
        assert_eq!(last_configure(&world), full, "{what}");
    }
    assert!(!world.told.ended);
}

/// A toplevel whose parent is `parent`, shown at `width` x `height`.
fn dialog(world: &mut World, parent: &Window, width: i32, height: i32) -> Window {
    let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", 6);
    let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
    let handle = world.handle();
    let surface = compositor.create_surface(&handle, ());
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let toplevel = xdg_surface.get_toplevel(&handle, ());
    toplevel.set_parent(Some(&parent.toplevel));
    let before = world.told.toplevel.len();
    surface.commit();
    world.until(
        |told| told.toplevel.len() > before,
        "the dialog's configure",
    );
    let serial = world.told.configure.take().expect("a serial");
    xdg_surface.ack_configure(serial);
    let window = Window {
        surface,
        xdg_surface,
        toplevel,
    };
    world.show(&window.surface, width, height, GREY);
    window
}

#[test]
fn a_dialog_shows_over_its_parent_at_its_own_size_and_stays_there() {
    let mut world = kiosk(Kiosk::default());
    let parent = world.window();
    let (width, height, _) = last_configure(&world);
    world.show(&parent.surface, width, height, GREY);
    let configures = world.told.toplevel.len();
    let asked = dialog(&mut world, &parent, 100, 80);
    // Its first configure leaves its size to it, and is no full screen.
    let (_, _, said) = &world.told.toplevel[configures];
    assert!(!states_of(said).contains(&FULLSCREEN), "{said:?}");
    // Centred across its parent, a third of the way down, as Mutter
    // places a dialog.
    let placed = (Some(((320 - 100) / 2, (240 - 80) / 3)), false);
    assert_eq!(held(&world, &asked), placed);
    asked.toplevel.set_minimized();
    asked.toplevel.set_maximized();
    world.pump();
    assert_eq!(held(&world, &asked), placed);
}

#[test]
fn every_key_the_desktop_keeps_reaches_the_kiosk_s_program() {
    let mut world = kiosk(Kiosk::default());
    let _seat = world.seat();
    let window = world.window();
    let (width, height, _) = last_configure(&world);
    world.show(&window.surface, width, height, GREY);
    world.point(10.0, 10.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    keys(&mut world);
    for codes in [
        &[KEY_LEFTALT, KEY_TAB][..],
        &[KEY_LEFTALT, KEY_F4],
        &[KEY_LEFTALT, KEY_ESC],
        &[KEY_LEFTCTRL, KEY_LEFTALT, KEY_F2],
        &[KEY_LEFTMETA],
        &[KEY_LEFTMETA, KEY_A],
    ] {
        pressed_together(&mut world, codes);
        assert_eq!(keys(&mut world), heard(codes), "{codes:?}");
        assert!(!world.session.input_state().is_switching(), "{codes:?}");
        assert!(!world.session.desktop().is_overview_shown(), "{codes:?}");
    }
    // Alt+F4 closed nothing.
    assert_eq!(world.told.closed, 0);
    // Super held while the pointer drags moves no window: the client hears
    // the button.
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(100.0, 100.0);
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
    let pointer: Vec<String> = world
        .told
        .take_heard()
        .into_iter()
        .filter(|line| line.starts_with("button "))
        .collect();
    assert_eq!(
        pointer,
        [
            format!("button {BTN_LEFT} pressed"),
            format!("button {BTN_LEFT} released")
        ]
    );
    assert_eq!(held(&world, &window), (Some((0, 0)), false));
}

#[test]
fn the_administrator_s_chord_asks_logind_for_the_login_prompt_s_console_and_reaches_no_client() {
    // Decision 0293, rule 2: the kiosk's chord takes the desktop's one way,
    // logind's `SwitchTo`. The kiosk runs on the first terminal; this
    // logind refuses the second, as every image's does until atomos's
    // authority answers its question (roadmap M4.125), and the refusal
    // leaves the session as it was and is said with its cause.
    let bus = system_bus();
    let stand_in = LogindStandIn::start(
        &bus,
        Keeping {
            terminal: 1,
            ..Keeping::default()
        },
    );
    let (screen, clock) = screen_of_the_tests_size();
    let session = Session::new(screen, us(), Some(seat(&bus))).expect("a session");
    let mut world = World::kiosk_stepped(
        session,
        Kiosk {
            administrator_key: atomos_kiosk_options::Chord::read("Ctrl+Alt+F12").ok(),
            blank_after_us: None,
        },
        clock,
    );
    let _seat = world.seat();
    let window = world.window();
    let (width, height, _) = last_configure(&world);
    world.show(&window.surface, width, height, GREY);
    world.point(10.0, 10.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    keys(&mut world);
    // The desktop's switch to a terminal is the client's key.
    pressed_together(&mut world, &[KEY_LEFTCTRL, KEY_LEFTALT, KEY_F2]);
    assert_eq!(
        keys(&mut world),
        heard(&[KEY_LEFTCTRL, KEY_LEFTALT, KEY_F2])
    );
    assert!(
        !stand_in
            .calls()
            .iter()
            .any(|call| call.starts_with("SwitchTo")),
        "{:?}",
        stand_in.calls()
    );
    // The chord is the compositor's: the client hears its modifiers, never
    // its key, and logind is asked for the second terminal.
    pressed_together(&mut world, &[KEY_LEFTCTRL, KEY_LEFTALT, KEY_F12]);
    assert_eq!(
        keys(&mut world),
        [
            format!("key {KEY_LEFTCTRL} pressed"),
            format!("key {KEY_LEFTALT} pressed"),
            format!("key {KEY_LEFTALT} released"),
            format!("key {KEY_LEFTCTRL} released"),
        ]
    );
    assert!(
        stand_in.calls().contains(&"SwitchTo 2".to_owned()),
        "{:?}",
        stand_in.calls()
    );
    let said = common::named(world.session.take_said());
    assert!(
        said.contains(&(
            Priority::Warning,
            COMPOSITOR_SWITCH_NOT_MADE.name,
            "no switch to virtual terminal 2: logind did not switch the virtual terminal: \
             the call was refused as org.freedesktop.DBus.Error.InvalidArgs: Invalid virtual \
             terminal"
                .to_owned()
        )),
        "{said:?}"
    );
    // Shift held as well is another chord: the client's.
    let shifted = [KEY_LEFTCTRL, KEY_LEFTALT, 42, KEY_F12];
    pressed_together(&mut world, &shifted);
    assert_eq!(keys(&mut world), heard(&shifted));
}

/// A headless screen whose turning off is refused while `refusing`.
#[derive(Debug)]
struct Stubborn {
    inner: Headless,
    refusing: bool,
}

impl Screen for Stubborn {
    fn now_us(&self) -> Result<i64, atomos_syscall_process::Errno> {
        self.inner.now_us()
    }

    fn heads(&self) -> Vec<Head> {
        self.inner.heads()
    }

    fn blank(&mut self) -> Result<(), Error> {
        if self.refusing {
            return Err(Error::Io(std::io::Error::other("the monitor refused")));
        }
        self.inner.blank()
    }

    fn unblank(&mut self) {
        self.inner.unblank();
    }

    fn is_busy(&self, head: usize) -> bool {
        self.inner.is_busy(head)
    }

    fn render(
        &mut self,
        head: usize,
        desktop: &mut Desktop,
        view: &View,
        interval_us: i64,
    ) -> Result<Rendered, Error> {
        self.inner.render(head, desktop, view, interval_us)
    }

    fn renderer(&mut self) -> &mut atomos_graphics::Renderer {
        self.inner.renderer()
    }
}

/// The entries the session said, as [`common::named`] gives them, waited
/// for until one of them is an instance of `wanted` whose text starts with
/// `opening`.
fn said_until<S: Screen>(
    world: &mut World<S>,
    wanted: &Message,
    opening: &str,
) -> Vec<(Priority, &'static str, String)> {
    let mut said = Vec::new();
    let started = Instant::now();
    while !said
        .iter()
        .any(|(_, message, line): &(Priority, &str, String)| {
            *message == wanted.name && line.starts_with(opening)
        })
    {
        world.pump();
        said.extend(common::named(world.session.take_said()));
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "never said {} as {opening:?}: {said:?}",
            wanted.name
        );
        world.rest();
    }
    said
}

/// A kiosk whose screen goes off after a second without input, its
/// program's window shown, and the window.
fn dark_kiosk() -> (World, Window) {
    let mut world = kiosk(Kiosk {
        administrator_key: None,
        blank_after_us: Some(1_000_000),
    });
    let window = world.window();
    let (width, height, _) = last_configure(&world);
    world.show(&window.surface, width, height, GREY);
    (world, window)
}

/// Whether the window's last configure says it is suspended.
fn told_suspended(told: &Told) -> bool {
    told.toplevel
        .last()
        .is_some_and(|(_, _, states)| states_of(states).contains(&SUSPENDED))
}

/// The screen off, nobody at the seat: the window in view is hidden and,
/// after Mutter's delay, told it is suspended, its waiting frame answered
/// with it for its toolkit to apply the state; input that wakes the screen
/// tells it it is not before the first frame.
#[test]
fn a_window_in_view_is_suspended_while_the_screen_is_off_and_woken_with_it() {
    let (mut world, window) = dark_kiosk();
    let _seat = world.seat();
    let id = server_id(&world, &window);
    assert!(world.session.desktop().is_exposed(&id));
    world.until_session(Session::is_blanked, "the screen off");
    world.until_session(
        |session| !session.desktop().is_exposed(&id),
        "nothing seen in the dark",
    );
    let done = world.told.done.len();
    let _frame = window.surface.frame(&world.handle(), ());
    window.surface.commit();
    world.until(told_suspended, "the window suspended in the dark");
    assert_eq!(record(&world, &window).suspension, Suspension::Suspended);
    world.until(
        |told| told.done.len() > done,
        "its frame answered with the suspension",
    );
    assert!(world.session.is_blanked());
    // Woken, it is told before the frame that shows it.
    let frames = world.session.statistics().drawn();
    world.tap(KEY_A);
    world.until_session(
        |session| session.statistics().drawn() > frames,
        "the first frame on again",
    );
    assert_eq!(record(&world, &window).suspension, Suspension::Active);
    world.until(|told| !told_suspended(told), "the window told it is not");
}

/// Suspended is a hint, no more: a client that plays on in the dark --
/// its buffers committed without frames, as a player's video does, its
/// round trips -- is served as before, only its frames held.
#[test]
fn a_client_playing_without_frames_in_the_dark_is_not_stopped() {
    let (mut world, window) = dark_kiosk();
    world.until(told_suspended, "the window suspended in the dark");
    let (width, height, _) = last_configure(&world);
    for frame in 0..10_u32 {
        let buffer = world.buffer(width, height, 0xff00_0000 | frame);
        window.surface.attach(Some(&buffer), 0, 0);
        window.surface.damage_buffer(0, 0, width, height);
        window.surface.commit();
        let done = world.told.done.len();
        let _sync = world.connection.display().sync(&world.handle(), ());
        world.until(|told| told.done.len() > done, "the round trip");
    }
    assert!(!world.told.ended);
    assert!(world.session.is_blanked());
    assert_eq!(record(&world, &window).suspension, Suspension::Suspended);
}

/// Nothing is drawn while `world`'s screen is off. `window`, its only
/// window, hidden since it went off, is due to be told it is suspended at
/// the time the wait for the word reached: a frame it asks for now is
/// answered by that, at once, there being no frame to answer it (the module
/// `desktop::occlusion`, Dark), and none is drawn. Off, and the window
/// suspended, the session names no time of its own. The frames answered
/// before that one are returned.
fn no_frame_while_off<S: Screen>(world: &mut World<S>, window: &Window) -> usize {
    let drawn = world.session.statistics().drawn();
    let answered = world.told.done.len();
    let _frame = window.surface.frame(&world.handle(), ());
    window.surface.commit();
    for _ in 0..20 {
        world.pump();
    }
    assert_eq!(
        world.session.statistics().drawn(),
        drawn,
        "no frame while off"
    );
    assert_eq!(
        world.session.desktop().windows()[0].suspension,
        Suspension::Suspended
    );
    assert_eq!(
        world.told.done.len(),
        answered + 1,
        "answered by the suspension"
    );
    assert_eq!(world.session.deadline(), None);
    answered
}

#[test]
fn the_screen_blanks_after_its_time_without_input_and_the_input_that_wakes_it_reaches_nobody() {
    let (inner, clock) = screen_of_the_tests_size();
    let screen = Stubborn {
        inner,
        refusing: true,
    };
    let session = Session::new(screen, us(), None).expect("a session");
    let mut world = World::kiosk_stepped(
        session,
        Kiosk {
            administrator_key: None,
            blank_after_us: Some(1_000_000),
        },
        clock,
    );
    let _seat = world.seat();
    let window = world.window();
    let (width, height, _) = last_configure(&world);
    world.show(&window.surface, width, height, GREY);
    world.point(10.0, 10.0);
    world.told.take_heard();
    world.session.take_said();
    // Refused, it is tried again after another such time.
    let said = said_until(
        &mut world,
        &COMPOSITOR_SCREEN_NOT_OFF,
        "the screen could not be turned off: the display's file descriptor failed: the monitor \
         refused",
    );
    assert!(!world.session.is_blanked(), "{said:?}");
    world.session.screen().refusing = false;
    let said = said_until(
        &mut world,
        &COMPOSITOR_SCREEN_OFF,
        "the screen is off: 1 s without input",
    );
    assert_eq!(
        said.last(),
        Some(&(
            Priority::Info,
            COMPOSITOR_SCREEN_OFF.name,
            "the screen is off: 1 s without input".to_owned()
        ))
    );
    assert!(world.session.is_blanked() && world.session.screen().inner.is_blanked());
    let answered = no_frame_while_off(&mut world, &window);
    // The key that wakes it reaches nobody, its release neither.
    world.tap(KEY_A);
    assert_eq!(keys(&mut world), Vec::<String>::new());
    assert_eq!(
        common::named(world.session.take_said()),
        [(
            Priority::Info,
            COMPOSITOR_SCREEN_ON.name,
            "the screen is on again: input woke it".to_owned()
        )]
    );
    assert!(!world.session.is_blanked());
    let _frame = window.surface.frame(&world.handle(), ());
    window.surface.commit();
    world.until(
        |told| told.done.len() > answered + 1,
        "the frame once on again",
    );
    // The next key is the client's.
    world.tap(KEY_A);
    assert_eq!(keys(&mut world), heard(&[KEY_A]));
    // A button that wakes it presses nothing.
    said_until(
        &mut world,
        &COMPOSITOR_SCREEN_OFF,
        "the screen is off: 1 s without input",
    );
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    assert!(!world.session.is_blanked());
    let buttons: Vec<String> = world
        .told
        .take_heard()
        .into_iter()
        .filter(|line| line.starts_with("button "))
        .collect();
    assert_eq!(buttons, Vec::<String>::new());
    // A key held while the screen goes dark: its release wakes the screen
    // and reaches the client, which would hear it held for ever otherwise.
    world.key(KEY_A, true);
    assert_eq!(keys(&mut world), [format!("key {KEY_A} pressed")]);
    said_until(
        &mut world,
        &COMPOSITOR_SCREEN_OFF,
        "the screen is off: 1 s without input",
    );
    world.key(KEY_A, false);
    assert_eq!(keys(&mut world), [format!("key {KEY_A} released")]);
    assert!(!world.session.is_blanked());
    assert_eq!(
        common::named(world.session.take_said()),
        [(
            Priority::Info,
            COMPOSITOR_SCREEN_ON.name,
            "the screen is on again: input woke it".to_owned()
        )]
    );
}

#[test]
fn a_session_back_in_front_turns_its_blank_screen_on() {
    let bus = Bus::start("compositor-logind");
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let (screen, clock) = screen_of_the_tests_size();
    let session = Session::new(screen, us(), Some(seat(&bus))).expect("a session");
    let mut world = World::kiosk_stepped(
        session,
        Kiosk {
            administrator_key: None,
            blank_after_us: Some(1_000_000),
        },
        clock,
    );
    said_until(
        &mut world,
        &COMPOSITOR_SCREEN_OFF,
        "the screen is off: 1 s without input",
    );
    // Away, it does not blank; back, it is on again at once.
    stand_in.say(common::logind::Say::Active(false, true));
    let said = common::named(common::logind::said_by_logind(&mut world.session));
    assert_eq!(
        said,
        [(
            Priority::Notice,
            COMPOSITOR_SESSION_AWAY.name,
            "the session left the front".to_owned()
        )]
    );
    assert_eq!(world.session.deadline(), None);
    stand_in.say(common::logind::Say::Active(true, false));
    let said = common::named(common::logind::said_by_logind(&mut world.session));
    assert_eq!(
        said,
        [
            (
                Priority::Info,
                COMPOSITOR_SCREEN_ON.name,
                "the screen is on again: the session is in front".to_owned()
            ),
            (
                Priority::Notice,
                COMPOSITOR_SESSION_IN_FRONT.name,
                "the session is in front again".to_owned()
            ),
        ]
    );
    assert!(!world.session.is_blanked());
    assert!(!world.session.screen().is_blanked());
}

#[test]
fn the_kiosk_s_program_s_first_frame_is_said_once_a_connection_with_the_time_since() {
    let mut world = kiosk(Kiosk::default());
    first_frame_said(&mut world);
    // Drawn again: said no more.
    let window = world.window();
    let (width, height, _) = last_configure(&world);
    world.show(&window.surface, width, height, GREY);
    world.pump();
    assert!(
        !world
            .session
            .take_said()
            .iter()
            .any(|(_, message, _)| message.name == COMPOSITOR_KIOSK_FIRST_FRAME.name),
    );
    // The program leaves and connects again: its first frame since is
    // said again.
    let clock = world.stepped().expect("a stepped clock");
    let World {
        mut session,
        connection,
        queue,
        ..
    } = world;
    drop((window, queue, connection));
    let started = Instant::now();
    while !session
        .take_said()
        .iter()
        .any(|(_, message, _)| message.name == COMPOSITOR_KIOSK_PROGRAM_LEFT.name)
    {
        session
            .dispatch_clients(session.now_us().expect("the clock"))
            .expect("the clients read");
        assert!(started.elapsed() < Timeout::Answer.duration(), "never left");
    }
    let mut world = World::kiosk_stepped(session, Kiosk::default(), clock);
    first_frame_said(&mut world);
}

/// The kiosk's program shows a window, and its first frame is said, with
/// a time from its connecting within the tests' patience.
fn first_frame_said(world: &mut World) {
    world.session.take_said();
    let window = world.window();
    let (width, height, _) = last_configure(world);
    world.show(&window.surface, width, height, GREY);
    let mut said = said_until(
        world,
        &COMPOSITOR_KIOSK_FIRST_FRAME,
        "the kiosk's program showed its first frame, ",
    );
    let (priority, _, line) = said.pop().expect("the entry");
    assert_eq!(priority, Priority::Info);
    let milliseconds: i64 = line
        .strip_prefix("the kiosk's program showed its first frame, ")
        .and_then(|rest| rest.strip_suffix(" ms after it connected"))
        .and_then(|number| number.parse().ok())
        .unwrap_or_else(|| panic!("{line}"));
    let patience: i64 = Timeout::Answer
        .duration()
        .as_millis()
        .try_into()
        .expect("ms");
    assert!((0..patience).contains(&milliseconds), "{line}");
}

#[test]
fn a_kiosk_client_that_cannot_be_served_is_said() {
    let mut session = Session::new(screen_of_the_tests_size().0, us(), None).expect("a session");
    session.set_kiosk(Kiosk::default(), session.now_us().expect("the clock"));
    // A stream the display cannot watch: a regular file, which epoll
    // refuses.
    let file = OwnedFd::from(std::fs::File::open("/proc/self/stat").expect("a file"));
    session.accept(Accepted::Client {
        stream: UnixStream::from(file),
        process: None,
    });
    let said = common::named(session.take_said());
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        (said[0].0, said[0].1),
        (Priority::Warning, COMPOSITOR_CLIENT_NOT_SERVED.name)
    );
    assert!(
        said[0].2.starts_with("a client could not be served: "),
        "{said:?}"
    );
}

/// What `stream`'s far end did: closed it (`true`), or kept it open and
/// silent.
fn closed(stream: &UnixStream) -> bool {
    stream.set_nonblocking(true).expect("not waiting");
    let mut byte = [0_u8; 1];
    match (&*stream).read(&mut byte) {
        Ok(read) => read == 0,
        Err(error) => {
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::WouldBlock,
                "{}",
                atomos_error::said(&error)
            );
            false
        }
    }
}

/// A client connected through the kiosk's listening socket, as the session
/// takes it: the client's end.
fn connected<S: Screen>(session: &mut Session<S>) -> UnixStream {
    let (client, server) = UnixStream::pair().expect("a socket pair");
    session.accept(Accepted::Client {
        stream: server,
        process: None,
    });
    client
}

#[test]
fn a_kiosk_serves_one_client_at_a_time_and_the_next_once_it_left() {
    let mut session = Session::new(screen_of_the_tests_size().0, us(), None).expect("a session");
    session.set_kiosk(Kiosk::default(), session.now_us().expect("the clock"));
    let first = connected(&mut session);
    assert_eq!(
        common::named(session.take_said()),
        [(
            Priority::Info,
            COMPOSITOR_KIOSK_PROGRAM_CONNECTED.name,
            "the kiosk's program connected".to_owned()
        )]
    );
    // A second while the first is connected: closed at once, and said.
    let second = connected(&mut session);
    assert_eq!(
        common::named(session.take_said()),
        [(
            Priority::Warning,
            COMPOSITOR_KIOSK_CLIENT_REFUSED.name,
            "refused a second client of the kiosk, while one is connected".to_owned()
        )]
    );
    assert!(closed(&second));
    assert!(!closed(&first));
    // The first leaves: said once its end is read.
    drop(first);
    let started = Instant::now();
    let mut said = Vec::new();
    while said.is_empty() {
        session
            .dispatch_clients(session.now_us().expect("the clock"))
            .expect("the clients read");
        said = common::named(session.take_said());
        assert!(started.elapsed() < Timeout::Answer.duration(), "never left");
    }
    assert_eq!(
        said,
        [(
            Priority::Info,
            COMPOSITOR_KIOSK_PROGRAM_LEFT.name,
            "the kiosk's program left; waiting for it to connect again".to_owned()
        )]
    );
    // The next is served, and held open.
    let third = connected(&mut session);
    assert_eq!(
        common::named(session.take_said()),
        [(
            Priority::Info,
            COMPOSITOR_KIOSK_PROGRAM_CONNECTED.name,
            "the kiosk's program connected".to_owned()
        )]
    );
    session
        .dispatch_clients(session.now_us().expect("the clock"))
        .expect("the clients read");
    assert!(!closed(&third));
}

#[test]
fn a_client_that_left_before_the_next_connects_is_said_to_have_left_first() {
    let mut session = Session::new(screen_of_the_tests_size().0, us(), None).expect("a session");
    session.set_kiosk(Kiosk::default(), session.now_us().expect("the clock"));
    let first = connected(&mut session);
    drop(first);
    // Its end read with the clients', before the next connects.
    session
        .dispatch_clients(session.now_us().expect("the clock"))
        .expect("the clients read");
    let _second = connected(&mut session);
    let said: Vec<(&str, String)> = session
        .take_said()
        .into_iter()
        .map(|(_, message, line)| (message.name, line))
        .collect();
    assert_eq!(
        said,
        [
            (
                COMPOSITOR_KIOSK_PROGRAM_CONNECTED.name,
                "the kiosk's program connected".to_owned()
            ),
            (
                COMPOSITOR_KIOSK_PROGRAM_LEFT.name,
                "the kiosk's program left; waiting for it to connect again".to_owned()
            ),
            (
                COMPOSITOR_KIOSK_PROGRAM_CONNECTED.name,
                "the kiosk's program connected".to_owned()
            ),
        ]
    );
}
