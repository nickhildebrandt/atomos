// SPDX-License-Identifier: GPL-3.0-or-later

//! The session observed in its own loop (the session road,
//! D-20261227-1526-4): the observation served where the root declares the
//! road and said, an observer the loop admits told the whole of what the
//! session shows and then each change -- a window mapped with its app id
//! and its first frame presented, the keyboard's focus through a menu's
//! grab, the lock, the overview with its search focused, a configure the
//! window acknowledged, its new size, its close, and whether the
//! compositor is idle as a configure waits and once it was answered, and
//! an input device the session took, to those observing then alone --,
//! one that leaves let go, and one the judge refuses closed unread.

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_compositor::headless::Headless;
use atomos_compositor::observation::Observation;
use atomos_compositor::observation::admission::Agent;
use atomos_compositor::session::{self, Session};
use atomos_compositor_interface::observation::{
    self as wire, Acknowledgement, Event, Focus, LIMIT, OBSERVE,
};
use atomos_event_loop::EventLoop;
use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_OBSERVATION_NOT_SERVED, COMPOSITOR_OBSERVED, COMPOSITOR_OBSERVER_GIVEN_UP,
    COMPOSITOR_OBSERVER_GONE, COMPOSITOR_OBSERVER_REFUSED,
};
use atomos_json::Map;
use atomos_peer::Refusal;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::connection;
use atomos_varlink::message::Call;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::xdg_shell::client::xdg_wm_base;

use common::devices::{FakeDevices, Queued};
use common::lock::{lock_client, lock_screen, unlock};
use common::logind::{Keeping, LogindStandIn, seat_with, system_bus};
use common::world::{Window, World, last_configure};

/// The kernel's key and button numbers the test presses.
const KEY_LEFTMETA: u32 = 125;
const BTN_LEFT: u32 = 0x110;

/// How long anything here is waited for: the session answers in its loop.
const PATIENCE: Duration = Timeout::Answer.duration();

/// The test agent a road names.
fn agent() -> Agent {
    Agent {
        slice: "atomos-test.slice".to_owned(),
        unit: "atomos-testd.service".to_owned(),
    }
}

/// A client of the observation at `path`, its `Observe` asked with
/// `more`.
fn observing(path: &Path) -> Client {
    let mut client = Client::connect(path, LIMIT, PATIENCE).expect("connected");
    let mut call = Call::new(OBSERVE, Map::new());
    call.more = true;
    client.send(&call, Vec::new(), PATIENCE).expect("asked");
    client
}

/// The next event `client` is told, on the way to `what`.
fn event_told(client: &mut Client, what: &str) -> Event {
    let answer = client
        .receive(PATIENCE)
        .unwrap_or_else(|error| panic!("{what} was not told: {}", atomos_error::said(&error)));
    assert!(answer.reply.continues, "{:?}", answer.reply);
    wire::read(&answer.reply.parameters).expect("an event")
}

/// `world`'s session observed in a directory of the test's own, its
/// observers judged by `judged`, in a loop of its own; the loop, and where
/// the observation is served.
fn observed(
    world: &mut World,
    directory: &Path,
    judged: impl Fn(&std::os::unix::net::UnixStream) -> Result<u32, Refusal> + 'static,
) -> (EventLoop<Session<Headless>>, std::path::PathBuf) {
    let observation = Observation::listen(directory, agent()).expect("bound");
    let path = observation.path().to_owned();
    assert!(!world.session.is_observed());
    world.session.observe(observation);
    assert!(world.session.is_observed());
    let event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    session::watch_observation(&event_loop.handle(), &world.session, judged).expect("watched");
    (event_loop, path)
}

/// What `client` is told through the first event `last` finds, within
/// [`PATIENCE`] in all.
fn told_through(
    client: &mut Client,
    what: &str,
    mut last: impl FnMut(&Event) -> bool,
) -> Vec<Event> {
    let deadline = Instant::now() + PATIENCE;
    let mut events = Vec::new();
    loop {
        assert!(Instant::now() < deadline, "{what} was not told: {events:?}");
        let event = event_told(client, what);
        let found = last(&event);
        events.push(event);
        if found {
            return events;
        }
    }
}

/// Everything `client` was told so far, none waited for: the session
/// tells its observers at the end of each turn, so what a pump told is
/// there to read once it returned.
fn told_so_far(client: &mut Client) -> Vec<Event> {
    let mut events = Vec::new();
    loop {
        match client.receive(Duration::ZERO) {
            Ok(answer) => {
                assert!(answer.reply.continues, "{:?}", answer.reply);
                events.push(wire::read(&answer.reply.parameters).expect("an event"));
            }
            Err(connection::Error::TimedOut(_)) => return events,
            Err(error) => panic!("the observation failed: {}", atomos_error::said(&error)),
        }
    }
}

/// The devices taken that `events` tell, by their nodes.
fn attached(events: &[Event]) -> Vec<&str> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Attached(node) => Some(node.as_str()),
            _ => None,
        })
        .collect()
}

/// Whether the compositor was last told idle in `events`.
fn last_idle(events: &[Event]) -> Option<bool> {
    events.iter().rev().find_map(|event| match event {
        Event::Idle(idle) => Some(*idle),
        _ => None,
    })
}

/// `world` pumped, every configure `window` is sent acknowledged as it
/// comes, until the session is idle, within [`PATIENCE`].
fn answered_until_idle(world: &mut World, window: &Window) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        world.pump();
        if let Some(serial) = world.told.configure.take() {
            window.xdg_surface.ack_configure(serial);
            continue;
        }
        if world.session.is_idle() {
            return;
        }
        assert!(Instant::now() < deadline, "the session never came to rest");
        world.rest(deadline);
    }
}

/// What `client` is told first, the whole of the session, through the
/// last of it, whether the compositor is idle.
fn whole(client: &mut Client) -> Vec<Event> {
    told_through(client, "the whole of the session", |event| {
        matches!(event, Event::Idle(_))
    })
}

/// Two turns of `event_loop`: the observer admitted, then what it asked
/// read and answered.
fn admitted_and_read(event_loop: &mut EventLoop<Session<Headless>>, world: &mut World) {
    for _ in 0..2 {
        event_loop
            .dispatch(Some(PATIENCE), &mut world.session)
            .expect("a turn");
    }
}

#[test]
fn an_observer_the_loop_admits_is_told_the_session_whole_and_then_a_window_and_its_first_frame() {
    let mut world = World::new(60_000);
    let directory = tempfile::tempdir().expect("a directory");
    let (mut event_loop, path) = observed(&mut world, directory.path(), |_| Ok(0));
    let mut client = observing(&path);
    admitted_and_read(&mut event_loop, &mut world);
    // The whole first, ending with whether the compositor is idle.
    let whole = whole(&mut client);
    assert!(whole.contains(&Event::Locked(false)), "{whole:?}");
    assert!(
        whole
            .iter()
            .any(|event| matches!(event, Event::Overview(overview) if !overview.open)),
        "{whole:?}"
    );
    // A window shown: mapped, and its first frame presented.
    let _window = world.shown(100, 80, 0xff33_6699);
    let mut mapped = None;
    let events = told_through(
        &mut client,
        "the window's first frame",
        |event| match event {
            Event::Mapped(window) => {
                mapped = Some(window.number);
                false
            }
            Event::Presented(presented) => Some(presented.number) == mapped,
            _ => false,
        },
    );
    assert!(
        matches!(events.last(), Some(Event::Presented(presented)) if presented.clock == wire::MONOTONIC),
        "{events:?}"
    );
    // An observer given up reads the end, and it is said.
    world.session.take_said();
    world.session.watched_observer(0, Ok(()));
    world
        .session
        .watched_observer(0, Err(std::io::Error::other("a test gives it up")));
    world.session.give_up_observer(0, "again");
    assert!(matches!(
        client.receive(PATIENCE),
        Err(connection::Error::Ended)
    ));
    assert_eq!(
        world.session.take_said(),
        [(
            Priority::Warning,
            &COMPOSITOR_OBSERVER_GIVEN_UP,
            "the observer, process 0, is given up: a test gives it up".to_owned()
        )]
    );
}

#[test]
fn a_window_s_configure_its_acknowledgement_new_size_and_close_are_told_and_idle_follows_them() {
    let mut world = World::new(60_000);
    let directory = tempfile::tempdir().expect("a directory");
    let (mut event_loop, path) = observed(&mut world, directory.path(), |_| Ok(0));
    let mut client = observing(&path);
    admitted_and_read(&mut event_loop, &mut world);
    let _ = whole(&mut client);
    // A window shown, and every configure it was sent answered: the
    // session at rest, told idle.
    let window = world.shown(100, 80, 0xff33_6699);
    answered_until_idle(&mut world, &window);
    let events = told_so_far(&mut client);
    let number = events
        .iter()
        .find_map(|event| match event {
            Event::Mapped(mapped) => Some(mapped.number),
            _ => None,
        })
        .expect("the window mapped");
    assert_eq!(last_idle(&events), Some(true), "{events:?}");
    // Maximised: a configure sent and not yet acknowledged, the session
    // told busy.
    window.toplevel.set_maximized();
    world.told.configure = None;
    world.until(|told| told.configure.is_some(), "the maximised configure");
    let serial = world.told.configure.take().expect("a serial");
    assert!(world.session.desktop().awaits_acknowledgement());
    assert!(!world.session.is_idle());
    let events = told_so_far(&mut client);
    assert_eq!(last_idle(&events), Some(false), "{events:?}");
    // Acknowledged, and drawn at its new size: the acknowledgement told
    // with its serial and size, the window placed anew, and idle again.
    window.xdg_surface.ack_configure(serial);
    let (width, height, _) = last_configure(&world);
    assert!(width > 100 && height > 80, "{width} x {height}");
    world.show(&window.surface, width, height, 0xff33_6699);
    answered_until_idle(&mut world, &window);
    let events = told_so_far(&mut client);
    assert!(
        events.contains(&Event::Acknowledged(Acknowledgement {
            number,
            serial,
            width,
            height,
        })),
        "{events:?}"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::Placed(placed) if placed.number == number
                && placed.shown.iter().any(|shown| (shown.area.width, shown.area.height) == (width, height))
        )),
        "{events:?}"
    );
    assert_eq!(last_idle(&events), Some(true), "{events:?}");
    // Closed: told unmapped.
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    window.surface.destroy();
    world.until_session(Session::is_idle, "the session at rest");
    let events = told_so_far(&mut client);
    assert!(events.contains(&Event::Unmapped(number)), "{events:?}");
    assert_eq!(last_idle(&events), Some(true), "{events:?}");
}

#[test]
fn a_device_the_session_took_is_told_to_the_observers_observing_then_and_to_no_later_one() {
    let bus = system_bus();
    let _stand_in = LogindStandIn::start(&bus, Keeping::default());
    let devices = FakeDevices::none();
    let played = std::rc::Rc::clone(&devices.played);
    let mut world = World::on_seat(seat_with(&bus, devices));
    let directory = tempfile::tempdir().expect("a directory");
    let (mut event_loop, path) = observed(&mut world, directory.path(), |_| Ok(0));
    let mut first = observing(&path);
    admitted_and_read(&mut event_loop, &mut world);
    let _ = whole(&mut first);
    // A device added as the session's seat reads its devices: told by its
    // node, at the end of that turn.
    let took = |world: &mut World, node: &'static str| {
        played.borrow_mut().queue.push(Queued::Found(node));
        let now_us = world.now_us();
        world.session.read_devices(now_us).expect("read");
        world.session.flush();
    };
    took(&mut world, "event5");
    assert_eq!(attached(&told_so_far(&mut first)), ["event5"]);
    // An observer admitted later is told the session as it is, and no
    // device taken before it.
    let mut second = observing(&path);
    admitted_and_read(&mut event_loop, &mut world);
    let as_it_is = whole(&mut second);
    assert_eq!(attached(&as_it_is), Vec::<&str>::new(), "{as_it_is:?}");
    // A device taken now is told to both.
    took(&mut world, "event6");
    for client in [&mut first, &mut second] {
        assert_eq!(attached(&told_so_far(client)), ["event6"]);
    }
}

#[test]
fn an_observer_the_judge_refuses_is_closed_unread_and_it_is_said() {
    let mut world = World::new(60_000);
    let directory = tempfile::tempdir().expect("a directory");
    let (mut event_loop, path) = observed(&mut world, directory.path(), |_| {
        Err(Refusal::Unadmitted {
            uid: 1000,
            pid: None,
            why: "atomos-testd.service runs as root, not as user 1000".to_owned(),
        })
    });
    let mut client = observing(&path);
    event_loop
        .dispatch(Some(PATIENCE), &mut world.session)
        .expect("a turn");
    // Closed with the call unread: the kernel resets the connection.
    assert!(matches!(
        client.receive(PATIENCE),
        Err(connection::Error::Socket(
            atomos_syscall_process::Errno::CONNRESET
        ))
    ));
    let said = world.session.take_said();
    assert!(
        said.iter()
            .any(|(priority, message, line)| *priority == Priority::Notice
                && *message == &COMPOSITOR_OBSERVER_REFUSED
                && line.contains(
                    "of user 1000 is admitted by none of the rules: atomos-testd.service runs \
                     as root, not as user 1000"
                )),
        "{said:?}"
    );
}

#[test]
fn the_road_declared_under_the_root_is_served_and_said_and_a_root_without_it_is_not() {
    let root = tempfile::tempdir().expect("a root");
    let runtime = tempfile::tempdir().expect("a runtime directory");
    let mut world = World::new(60_000);
    let mut event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    let declared = |world: &mut World, directory: &Path| {
        session::observe_where_declared(
            &event_loop.handle(),
            &mut world.session,
            root.path(),
            directory,
        )
        .expect("the loop took it");
        world.session.take_said()
    };
    world.session.take_said();
    assert_eq!(declared(&mut world, runtime.path()), []);
    assert!(!world.session.is_observed());
    let marker = root
        .path()
        .join(atomos_image_names::ROAD.trim_start_matches('/'));
    std::fs::create_dir_all(marker.parent().expect("a parent")).expect("made");
    std::fs::write(
        &marker,
        atomos_image_names::road("atomos-test.slice", "atomos-testd.service"),
    )
    .expect("laid");
    let served = runtime.path().join(wire::INTERFACE);
    assert_eq!(
        declared(&mut world, runtime.path()),
        [(
            Priority::Notice,
            &COMPOSITOR_OBSERVED,
            format!(
                "the session is observed: what it shows is told at {} to the test agent's unit \
                 atomos-testd.service alone",
                served.display()
            )
        )]
    );
    assert!(world.session.is_observed());
    // A runtime directory that is gone: nothing served, the error said.
    let mut unserved = World::new(60_000);
    unserved.session.take_said();
    let gone = runtime.path().join("gone");
    let said = declared(&mut unserved, &gone);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Error);
    assert_eq!(said[0].1, &COMPOSITOR_OBSERVATION_NOT_SERVED);
    assert!(
        said[0]
            .2
            .starts_with("the observation's socket could not be bound at "),
        "{said:?}"
    );
    assert!(!unserved.session.is_observed());
    // A session nobody observes is watched for nothing, admits nobody and
    // reads nobody.
    session::watch_observation(&event_loop.handle(), &unserved.session, |_| Ok(0))
        .expect("nothing to watch");
    let (stream, _other) = std::os::unix::net::UnixStream::pair().expect("a pair");
    assert!(unserved.session.admit_observer(stream, |_| Ok(0)).is_none());
    assert!(!unserved.session.read_observer(0));
    // The machine's judge over the road served: this test's process is in
    // no unit of the test agent's, and is closed unread, said.
    let _refused = observing(&served);
    event_loop
        .dispatch(Some(PATIENCE), &mut world.session)
        .expect("a turn");
    let said = world.session.take_said();
    assert!(
        said.iter()
            .any(|(priority, message, line)| *priority == Priority::Notice
                && *message == &COMPOSITOR_OBSERVER_REFUSED
                && line.starts_with("an observer is refused, its connection closed unread: ")),
        "{said:?}"
    );
}

#[test]
fn a_lock_is_told_with_the_part_that_has_the_keyboard_and_its_end() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let directory = tempfile::tempdir().expect("a directory");
    let (mut event_loop, path) = observed(&mut world, directory.path(), |_| Ok(0));
    let mut client = observing(&path);
    admitted_and_read(&mut event_loop, &mut world);
    assert!(whole(&mut client).contains(&Event::Locked(false)));
    let mut screen_locker = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut screen_locker);
    let (mut locked, mut part) = (false, None);
    told_through(&mut client, "the lock and its part", |event| {
        match event {
            Event::Locked(true) => locked = true,
            Event::Focus(Focus::Part(role)) => part = Some(role.clone()),
            _ => {}
        }
        locked && part.is_some()
    });
    assert_eq!(part.as_deref(), Some("lock"));
    unlock(&mut world, &mut screen_locker);
    told_through(&mut client, "the lock's end", |event| {
        *event == Event::Locked(false)
    });
}

#[test]
fn an_observer_that_leaves_is_let_go_and_said() {
    let mut world = World::new(60_000);
    let directory = tempfile::tempdir().expect("a directory");
    let (mut event_loop, path) = observed(&mut world, directory.path(), |_| Ok(7));
    let mut client = observing(&path);
    admitted_and_read(&mut event_loop, &mut world);
    let _ = whole(&mut client);
    world.session.take_said();
    drop(client);
    event_loop
        .dispatch(Some(PATIENCE), &mut world.session)
        .expect("a turn");
    assert_eq!(
        world.session.take_said(),
        [(
            Priority::Info,
            &COMPOSITOR_OBSERVER_GONE,
            "the observer, process 7, is gone: it ended its connection".to_owned()
        )]
    );
    // Let go: the loop watches it no more, and nothing more is read of it.
    assert!(!world.session.read_observer(0));
}

#[test]
fn an_app_s_window_its_menu_and_the_overview_are_told_with_the_keyboard_s_focus() {
    let mut world = World::new(60_000);
    let (seat, _keyboard, _pointer) = world.seat();
    let directory = tempfile::tempdir().expect("a directory");
    let (mut event_loop, path) = observed(&mut world, directory.path(), |_| Ok(0));
    let mut client = observing(&path);
    admitted_and_read(&mut event_loop, &mut world);
    let _ = whole(&mut client);
    // An app's window, its app id told, and given the keyboard as the
    // person started it: by the launcher's token, as showing alone gains
    // a window no focus (R22.88).
    let window = world.window();
    window
        .toplevel
        .set_app_id(common::wire("de.ts13.atomos.Calculator"));
    world.launch(&window.surface);
    world.show(&window.surface, 200, 160, 0xffff_0000);
    let (mut mapped, mut focused) = (None, None);
    told_through(&mut client, "the app's window with the keyboard", |event| {
        match event {
            Event::Mapped(window) => mapped = Some(window.clone()),
            Event::Focus(focus) => focused = Some(focus.clone()),
            _ => {}
        }
        mapped.is_some() && matches!(focused, Some(Focus::Window(_)))
    });
    let mapped = mapped.expect("mapped");
    assert_eq!(mapped.app.as_deref(), Some("de.ts13.atomos.Calculator"));
    assert_eq!(focused, Some(Focus::Window(mapped.number)));
    // A menu of the window's that takes the keyboard by its grab: the
    // window keeps it as an observer is told it.
    world.point(70.0, 50.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let pressed = world.told.pressed.expect("the press told");
    let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
    let handle = world.handle();
    let positioner = wm_base.create_positioner(&handle, ());
    positioner.set_size(40, 30);
    positioner.set_anchor_rect(10, 10, 1, 1);
    let surface = world.bare();
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let menu = xdg_surface.get_popup(Some(&window.xdg_surface), &positioner, &handle, ());
    menu.grab(&seat, pressed);
    world.told.configure = None;
    surface.commit();
    world.until(|told| told.configure.is_some(), "the menu's configure");
    let configured = world.told.configure.take().expect("a serial");
    xdg_surface.ack_configure(configured);
    world.show(&surface, 40, 30, 0xff00_ff00);
    assert_eq!(world.session.desktop().popups().len(), 1);
    let mut second = observing(&path);
    admitted_and_read(&mut event_loop, &mut world);
    assert!(
        whole(&mut second).contains(&Event::Focus(Focus::Window(mapped.number))),
        "the menu's window has the keyboard"
    );
    drop(second);
    menu.destroy();
    xdg_surface.destroy();
    surface.destroy();
    world.pump();
    // The overview opened, its component shown and given the keyboard:
    // told open with its search focused.
    let mut overview = world.shell(ShellRole::Overview);
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    let _component = world.as_guest(&mut overview, |world| {
        let _seat = world.seat();
        world.shown(320, 240, 0x0000_0000)
    });
    world.as_guest(&mut overview, World::pump);
    told_through(
        &mut client,
        "the overview's search focused",
        |event| matches!(event, Event::Overview(shown) if shown.open && shown.search_focused),
    );
}
