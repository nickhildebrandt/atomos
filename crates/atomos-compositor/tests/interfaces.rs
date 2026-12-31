// SPDX-License-Identifier: GPL-3.0-or-later

//! The privileged interfaces on a bus of the test's own (atomos's broker,
//! which hands over a sender's pidfd), answering a client of
//! the test: a picture of the headless screen taken for a caller in a unit
//! allowed and its flash shown, every refusal -- a caller outside the
//! units, a unit transient or read from outside `/usr`, no manager, a
//! judgment late, an area off the screen, a capture too soon, a sender with
//! a call already judged, the bound of judgments, a holder of systemd's
//! name that the system's manager does not name the person's manager -- and
//! the standard answers of a D-Bus object. The caller is the test's own
//! process, which the files under the test's roots place in a unit, or out
//! of it; the person's service manager is a connection of the test's own,
//! which holds its name and says what the unit is, and which the system's
//! manager of the test's own, on a system bus of its own, names as hers --
//! the test's process -- or not.

mod common;

#[path = "interfaces/casting.rs"]
mod casting;

use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io::Read as _;
use std::num::NonZeroU32;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::Child;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_bus::broker::{Broker, Limits, Monitoring, Options};
use atomos_bus_policy::{Policy, Scope};
use atomos_compositor::capture;
use atomos_compositor::headless::Headless;
use atomos_compositor::interfaces::callers::Callers;
use atomos_compositor::interfaces::lock::{self, CHANGED, LOCKED};
use atomos_compositor::interfaces::screencast;
use atomos_compositor::interfaces::screenshot::{AREA, INTERFACE, SCREEN};
use atomos_compositor::interfaces::{
    self, INTROSPECTION, Interfaces, JUDGED_WITHIN, JUDGING, NAME, PATH,
};
use atomos_compositor::session::{self, Session};
use atomos_dbus::authentication::Guid;
use atomos_dbus::connection::Connection;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Argument, Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{BUS, BUS_PATH, FAILED, INTROSPECTABLE, MONITORING, PEER};
use atomos_dbus::value::{Array, Value};
use atomos_event_loop::{EventLoop, Generic, LoopHandle, PostAction, RegistrationToken};
use atomos_journal::Priority;
use atomos_journal::entry::Entry;
use atomos_journal::message::compositor::{
    CALLER, COMPOSITOR_CALL_REFUSED, COMPOSITOR_CAST_ENDED, COMPOSITOR_CAST_NOT_STARTED,
    COMPOSITOR_CAST_STARTED, COMPOSITOR_INTERFACES_NOT_SERVED, COMPOSITOR_INTERFACES_SERVED,
    COMPOSITOR_INTERFACES_STOPPED, COMPOSITOR_SCREENSHOT_NOT_TAKEN, COMPOSITOR_SCREENSHOT_TAKEN,
    PICTURE_SIZE, REFUSAL,
};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_peer::{Roots, UserUnit, group_of};
use atomos_pipewire::protocol::Interface;
use atomos_systemd_client::unit::UnitPath;
use atomos_testkit::peers::{own_uid, written};
use atomos_testkit::pipewire::daemon::{CLIENTS, Clients, Daemon, MANAGER, text};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::user_manager::SystemManager;
use atomos_wayland_protocols::role::ShellRole;

use common::logind::Bus;
use common::socket::readable;
use common::world::{HEIGHT, WIDTH, World, background, covers, cursor_drawn, near, pixel};

/// The unit the tests allow.
const ASKING: UserUnit<'static> = UserUnit {
    slice: "session.slice",
    name: "atomos-asking.service",
};

/// A unit the tests do not allow.
const OTHER: UserUnit<'static> = UserUnit {
    slice: "app.slice",
    name: "atomos-other.service",
};

/// The units the tests' compositor answers.
const ALLOWED: &[UserUnit<'static>] = &[ASKING];

/// How long a test waits for an answer.
const PATIENCE: Duration = Timeout::Answer.duration();

/// White, opaque, as the screen holds it: a flash at its start.
const WHITE: [u8; 4] = [255; 4];

/// What the test's manager says a unit is: made at run time or not, the
/// file it is read from, and the files that change it.
#[derive(Debug, Clone)]
struct Unit {
    transient: bool,
    fragment: &'static str,
    drop_ins: &'static [&'static str],
}

/// A unit installed with the image, as a person's manager says of it.
const INSTALLED: Unit = Unit {
    transient: false,
    fragment: "/usr/lib/systemd/user/atomos-asking.service",
    drop_ins: &["/usr/lib/systemd/user/service.d/10-timeout-abort.conf"],
};

/// A unit of the person's own, shadowing the image's: a file of its name in
/// her home, as her manager says of it.
const SHADOWED: Unit = Unit {
    transient: false,
    fragment: "/home/person/.config/systemd/user/atomos-asking.service",
    drop_ins: &[],
};

/// The person's service manager of the test's own: it holds
/// systemd's name and, while it answers, says every unit is `unit`.
struct Manager {
    connection: Connection,
    unit: Unit,
    answering: bool,
    /// The questions it was asked, as it read them.
    asked: Vec<Message>,
}

impl Manager {
    /// The manager on `bus`, saying every unit is `unit`.
    fn start(bus: &Bus, unit: Unit) -> Self {
        let mut connection = Connection::open(bus.address(), PATIENCE).expect("a manager");
        // `DO_NOT_QUEUE`, and the name taken.
        let taken =
            connection
                .request_name(
                    const {
                        ReverseDomainName::standard(
                            Standard::FreeDesktop,
                            "org.freedesktop.systemd1",
                        )
                    },
                    4,
                    PATIENCE,
                )
                .expect("asked for the name");
        assert_eq!(taken, 1, "the manager's name taken");
        Self {
            connection,
            unit,
            answering: true,
            asked: Vec::new(),
        }
    }

    /// Reads what came, and answers every question of what a unit is
    /// while it answers; the bus's signals passed over.
    fn serve(&mut self) {
        while let Some(question) = self.connection.receive(Duration::ZERO).expect("read") {
            if question.kind() != Kind::MethodCall {
                continue;
            }
            if self.answering {
                let answer = self.told(&question);
                let _serial = self.connection.send(&answer, PATIENCE).expect("answered");
            }
            self.asked.push(question);
        }
    }

    /// Its answer to `question`: what [`Manager::unit`] is.
    fn told(&self, question: &Message) -> Message {
        told(question, &self.unit)
    }
}

/// The answer to `question` of what a unit is: `unit`, among properties a
/// manager says too.
fn told(question: &Message, unit: &Unit) -> Message {
    let drop_ins = Array::new(
        Type::String,
        unit.drop_ins
            .iter()
            .map(|path| Value::from(*path))
            .collect(),
    )
    .expect("as");
    let entries = [
        ("Id", Value::from("atomos-asking.service")),
        ("LoadState", Value::from("loaded")),
        ("SubState", Value::from("running")),
        ("Transient", Value::Boolean(unit.transient)),
        ("FragmentPath", Value::from(unit.fragment)),
        ("DropInPaths", drop_ins.into()),
        ("ActiveState", Value::from("active")),
    ]
    .into_iter()
    .map(|(key, value)| (key.into(), Value::Variant(Box::new(value))))
    .collect();
    let properties = Array::dictionary(Type::String, Type::Variant, entries).expect("a{sv}");
    Message::method_return(question)
        .and_then(|answer| answer.with_body(vec![properties.into()]))
        .expect("an answer")
}

/// A compositor serving its interfaces on a bus of the test's own, and a
/// client of the bus: the test's process, in `unit` as the files under its
/// roots say.
struct Place {
    world: World,
    interfaces: Interfaces,
    client: Connection,
    manager: Option<Manager>,
    bus: Bus,
    /// The system's manager, which anchors the person's.
    system: SystemManager,
    directory: tempfile::TempDir,
}

/// An entry said, as [`Place::said`] gives it, and its fields, each a name
/// and its value.
type SaidWithFields = ((Priority, &'static str, String), Vec<(String, String)>);

impl Place {
    /// The test's process in `unit`, which the manager says is installed.
    fn in_unit(unit: &UserUnit<'_>) -> Self {
        Self::managed(unit, Some(INSTALLED))
    }

    /// The test's process in `unit`, which the manager says is `said`; no
    /// manager on the bus where it is `None`.
    fn managed(unit: &UserUnit<'_>, said: Option<Unit>) -> Self {
        let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
        let uid = own_uid();
        let written = written(
            directory.path(),
            (uid, std::process::id()),
            &[&group_of(uid, unit)],
            Some("active"),
        );
        let roots = Roots {
            groups: written.groups,
            users: written.users,
            sessions: written.sessions,
        };
        // Monitored, as a test image's buses are: a test watches what the
        // compositor asks of the bus.
        let bus = Bus::configured(
            "compositor-interfaces",
            atomos_testkit::bus::Configuration::session().monitored(),
        );
        let system = SystemManager::played("compositor-system");
        let interfaces = Interfaces::open(
            bus.address(),
            system.address(),
            Callers::new(uid, roots, ALLOWED),
        )
        .unwrap_or_else(|error| panic!("served: {}", atomos_error::said(&error)));
        let client = Connection::open(bus.address(), PATIENCE).expect("a client");
        let manager = said.map(|unit| Manager::start(&bus, unit));
        Self {
            world: World::new(60_000),
            interfaces,
            client,
            manager,
            bus,
            system,
            directory,
        }
    }

    /// The same, streaming to the PipeWire whose socket is in `directory`.
    fn with_pipewire(self, directory: &std::path::Path) -> Self {
        Self {
            interfaces: self.interfaces.with_pipewire(directory.to_owned()),
            ..self
        }
    }

    /// Serves at `at_us` until a cast runs: its call judged, and its stream
    /// asked for.
    fn cast_started(&mut self, at_us: i64) {
        let start = Instant::now();
        loop {
            self.interfaces
                .serve(&mut self.world.session, at_us)
                .unwrap_or_else(|error| panic!("served: {}", atomos_error::said(&error)));
            self.manager().serve();
            if self.interfaces.casting() == 1 {
                return;
            }
            assert!(start.elapsed() < PATIENCE, "no cast started");
            let left = PATIENCE.saturating_sub(start.elapsed());
            let manager = &self.manager.as_ref().expect("a manager").connection;
            readable(&[self.interfaces.as_fd(), manager.as_fd()], left);
        }
    }

    /// The test's process moved from `from` to `unit`, as the files under
    /// its roots say from now on.
    fn moved(&self, from: &UserUnit<'_>, unit: &UserUnit<'_>) {
        let uid = own_uid();
        let left = self
            .directory
            .path()
            .join("cgroup")
            .join(group_of(uid, from).trim_start_matches('/'))
            .join("cgroup.procs");
        std::fs::write(left, "").expect("the process gone from its group");
        let _written = written(
            self.directory.path(),
            (uid, std::process::id()),
            &[&group_of(uid, unit)],
            Some("active"),
        );
    }

    /// The test's manager.
    fn manager(&mut self) -> &mut Manager {
        self.manager.as_mut().expect("a manager")
    }

    /// Serves at `at_us` until the manager was asked what the caller's
    /// unit is: the question, as it read it.
    fn manager_asked(&mut self, at_us: i64) -> Message {
        let start = Instant::now();
        loop {
            self.interfaces
                .serve(&mut self.world.session, at_us)
                .unwrap_or_else(|error| panic!("served: {}", atomos_error::said(&error)));
            self.manager().serve();
            if let Some(question) = self.manager().asked.pop() {
                return question;
            }
            assert!(start.elapsed() < PATIENCE, "the manager was not asked");
            let left = PATIENCE.saturating_sub(start.elapsed());
            let manager = &self.manager.as_ref().expect("a manager").connection;
            readable(
                &[
                    self.interfaces.as_fd(),
                    self.interfaces.system(),
                    manager.as_fd(),
                ],
                left,
            );
        }
    }

    /// A client of the bus besides the first.
    fn client(&self) -> Connection {
        Connection::open(self.bus.address(), PATIENCE).expect("a client")
    }

    /// `call` sent by the client, and its answer.
    fn asked(&mut self, call: &Message) -> Message {
        let serial = self.client.send(call, PATIENCE).expect("sent");
        self.answer(serial)
    }

    /// Serves until the client has the answer to its call of `serial`, the
    /// session's clock read as it said when the answer was asked for: one
    /// moment for the whole judgment, which a loaded machine's turns never
    /// stretch past its bound.
    fn answer(&mut self, serial: NonZeroU32) -> Message {
        self.answer_at(serial, self.world.now_us())
    }

    /// [`Place::answer`], the session's clock read as `at_us`.
    fn answer_at(&mut self, serial: NonZeroU32, at_us: i64) -> Message {
        let start = Instant::now();
        loop {
            self.interfaces
                .serve(&mut self.world.session, at_us)
                .unwrap_or_else(|error| panic!("served: {}", atomos_error::said(&error)));
            if let Some(manager) = &mut self.manager {
                manager.serve();
            }
            if let Some(answer) = answered(&mut self.client, serial) {
                return answer;
            }
            assert!(start.elapsed() < PATIENCE, "no answer came");
            let left = PATIENCE.saturating_sub(start.elapsed());
            // A capture's answer waits for its read back, which the
            // session's descriptor says has taken a step.
            let mut sockets = vec![
                self.interfaces.as_fd(),
                self.interfaces.system(),
                self.client.as_fd(),
                self.world.session.readbacks(),
            ];
            if let Some(manager) = &self.manager {
                sockets.push(manager.connection.as_fd());
            }
            readable(&sockets, left);
        }
    }

    /// The entries said, as their priority, the name of their message and
    /// their text.
    fn said(&mut self) -> Vec<(Priority, &'static str, String)> {
        self.said_with_fields()
            .into_iter()
            .map(|(said, _)| said)
            .collect()
    }

    /// The entries said, each as [`Place::said`] gives it and its fields,
    /// each a name and its value.
    fn said_with_fields(&mut self) -> Vec<SaidWithFields> {
        self.interfaces
            .take_said()
            .into_iter()
            .map(|((priority, message, text), fields)| {
                (
                    (priority, message.id, text),
                    fields
                        .into_iter()
                        .map(|(name, value)| (name.word().to_owned(), value))
                        .collect(),
                )
            })
            .collect()
    }
}

/// The answer to `client`'s call of `serial`, where it came; what else
/// came is passed over.
fn answered(client: &mut Connection, serial: NonZeroU32) -> Option<Message> {
    answered_keeping(client, serial, &mut Vec::new())
}

/// The answer to `client`'s call of `serial`, where it came; what else
/// came is kept in `kept`, in its order.
fn answered_keeping(
    client: &mut Connection,
    serial: NonZeroU32,
    kept: &mut Vec<Message>,
) -> Option<Message> {
    while let Some(message) = client.receive(Duration::ZERO).expect("received") {
        if message.reply_serial() == Some(serial) {
            return Some(message);
        }
        kept.push(message);
    }
    None
}

/// What the bus sent `connection` so far: the bus routes in order, so what
/// it sent before its answer to a question asked now holds every message
/// routed to it before -- a signal of another connection among them.
fn sent_before_now(connection: &mut Connection) -> Vec<Message> {
    let id = Message::method_call(BUS_PATH, "GetId")
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination(BUS.word()))
        .expect("a call");
    let asked = connection.send(&id, PATIENCE).expect("sent");
    let start = Instant::now();
    let mut sent = Vec::new();
    while answered_keeping(connection, asked, &mut sent).is_none() {
        let left = PATIENCE.saturating_sub(start.elapsed());
        assert!(!left.is_zero(), "the bus did not answer");
        readable(&[connection.as_fd()], left);
    }
    sent
}

/// The node and the reason of `message` where it is the compositor's
/// signal that a stream stopped.
fn stopped_of(message: &Message) -> Option<(u32, String)> {
    let of_screencast = message.kind() == Kind::Signal
        && message.path().is_some_and(|path| path == PATH)
        && message
            .interface()
            .is_some_and(|interface| interface == screencast::INTERFACE.word())
        && message
            .member()
            .is_some_and(|member| member == screencast::STOPPED);
    match message.body() {
        Ok([Value::Uint32(node), Value::String(reason)]) if of_screencast => {
            Some((*node, reason.clone()))
        }
        _ => None,
    }
}

/// Waits until the bus has passed on everything `client` sent: it reads a
/// connection's messages in order, so its answer to a question of its own
/// comes after it routed every message before the question.
fn passed_on(client: &mut Connection) {
    let _owner = client
        .name_owner("org.freedesktop.DBus", PATIENCE)
        .expect("the bus answers");
}

/// That the bus drops a reply nobody asked for, as atomos's broker does on
/// every bus where `dbus-daemon`'s session policy passes it on: a forged
/// answer never reaches the compositor, the bus the first to stop it. What
/// the compositor does with one that came all the same -- passed over
/// unless it is of the connection asked -- its own tests hold
/// (`interfaces::tests`).
fn the_bus_drops_a_reply_nobody_asked_for(place: &Place) {
    let mut forger = place.client();
    let mut receiver = place.client();
    let receiving = receiver.unique_name().to_string();
    let question = Message::method_call("/", "Asked")
        .and_then(|call| call.with_sender(&receiving))
        .and_then(|call| call.encode(NonZeroU32::MIN))
        .and_then(|bytes| Message::read(&bytes))
        .expect("a question nobody asked");
    let unasked = Message::method_return(&question).expect("an answer");
    let _sent = forger.send(&unasked, PATIENCE).expect("sent");
    // The bus routed the reply before it answered the forger; the
    // receiver's own answer then comes behind it, had it been passed on.
    passed_on(&mut forger);
    passed_on(&mut receiver);
    assert!(
        answered(&mut receiver, NonZeroU32::MIN).is_none(),
        "the bus passed on a reply nobody asked for"
    );
}

/// A call of `member` of `interface` at `path`, with `body`.
fn call(
    path: &str,
    interface: Option<ReverseDomainName>,
    member: &str,
    body: Vec<Value>,
) -> Message {
    let call = Message::method_call(path, member)
        .and_then(|call| call.with_destination(NAME.word()))
        .expect("a call");
    let call = match interface {
        Some(interface) => call.with_interface(interface).expect("an interface"),
        None => call,
    };
    call.with_body(body).expect("a body")
}

/// The screenshot of the whole screen, the pointer in it or not.
fn screen(cursor: bool) -> Message {
    call(PATH, Some(INTERFACE), SCREEN, vec![Value::Boolean(cursor)])
}

/// The screenshot of an area.
fn area(x: i32, y: i32, width: u32, height: u32) -> Message {
    call(
        PATH,
        Some(INTERFACE),
        AREA,
        vec![
            Value::Int32(x),
            Value::Int32(y),
            Value::Uint32(width),
            Value::Uint32(height),
            Value::Boolean(false),
        ],
    )
}

/// The picture an answer hands over: its width, height and pixels.
fn picture(mut answer: Message) -> (u32, u32, Vec<u8>) {
    assert_eq!(
        answer.kind(),
        Kind::MethodReturn,
        "{:?}",
        answer.error_text()
    );
    let (width, height) = match answer.body().expect("a body") {
        [
            Value::Uint32(width),
            Value::Uint32(height),
            Value::UnixFd(0),
        ] => (*width, *height),
        other => panic!("not a picture: {other:?}"),
    };
    let [pixels] = <[_; 1]>::try_from(answer.take_fds()).expect("one descriptor");
    let pixels = std::fs::read(format!(
        "/proc/self/fd/{}",
        std::os::fd::AsRawFd::as_raw_fd(&pixels)
    ))
    .expect("the pixels read");
    (width, height, pixels)
}

/// The error an answer is, and what it says.
fn refusal(answer: &Message) -> (String, String) {
    assert_eq!(answer.kind(), Kind::Error);
    (
        answer
            .error_name()
            .map(ToString::to_string)
            .expect("a name"),
        answer.error_text().unwrap_or_default().to_owned(),
    )
}

/// Waits out a capture's flash: the frame that starts it, and those that
/// ease it out, until the first that draws it no more -- after which the
/// next capture is taken.
fn flash_waited_out(world: &mut World) {
    world.until_session(
        |session| session.desktop().flash().is_some(),
        "the frame after the capture",
    );
    world.until_session(
        |session| session.desktop().flash().is_none(),
        "the frame after the flash",
    );
}

#[test]
fn a_caller_in_a_unit_allowed_takes_the_screen_as_it_shows() {
    let mut place = Place::in_unit(&ASKING);
    let _window = place.world.shown(100, 80, 0xff33_6699);
    let shown = place.world.session.screen().read().expect("the screen");
    let (width, height, pixels) = picture(place.asked(&screen(true)));
    assert_eq!((width, height), (WIDTH, HEIGHT));
    assert_eq!(pixels.len(), shown.len());
    assert!(
        pixels == shown,
        "the picture is the screen, the pointer in it"
    );
    let noted = place.said_with_fields();
    let said: Vec<_> = noted.iter().map(|(said, _)| said.clone()).collect();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        (said[0].0, said[0].1),
        (Priority::Info, COMPOSITOR_SCREENSHOT_TAKEN.id)
    );
    // Its size, and whose call it answered.
    assert!(
        said[0]
            .2
            .starts_with(&format!("took a picture of {WIDTH}x{HEIGHT} for :1.")),
        "{said:?}"
    );
    // And each in a field of its own, which a reader reads.
    let fields = &noted[0].1;
    assert_eq!(
        fields
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        [CALLER.word(), PICTURE_SIZE.word()]
    );
    assert!(fields[0].1.starts_with(":1."), "{fields:?}");
    assert_eq!(fields[1].1, format!("{WIDTH}x{HEIGHT}"));

    // Without the pointer: the same wherever the pointer is not.
    flash_waited_out(&mut place.world);
    let cursor = cursor_drawn(place.world.session.desktop());
    let (_, _, cursorless) = picture(place.asked(&screen(false)));
    let mut differs = false;
    for y in 0..HEIGHT {
        for x in 0..WIDTH {
            let under = cursor.is_some_and(|place| {
                let (x, y) = (i32::try_from(x).expect("x"), i32::try_from(y).expect("y"));
                covers(place, x, y)
            });
            let same = pixel(&cursorless, WIDTH, x, y) == pixel(&shown, WIDTH, x, y);
            if under {
                differs |= !same;
            } else {
                assert!(same, "({x}, {y}) is no pointer's");
            }
        }
    }
    assert_eq!(differs, cursor.is_some(), "the pointer is left out");

    // An area: those pixels of the screen, rows from the top.
    flash_waited_out(&mut place.world);
    let (width, height, part) = picture(place.asked(&area(10, 20, 30, 40)));
    assert_eq!((width, height), (30, 40));
    for y in 0..40 {
        for x in 0..30 {
            assert_eq!(
                pixel(&part, 30, x, y),
                pixel(&cursorless, WIDTH, x + 10, y + 20),
                "({x}, {y})"
            );
        }
    }
}

#[test]
fn every_picture_flashes_on_the_screen_and_the_flash_eases_out() {
    let mut place = Place::in_unit(&ASKING);
    place.world.pump();
    assert!(near(place.world.pixel(1, 1), background()));
    let _picture = picture(place.asked(&area(0, 0, 8, 8)));
    // The frame after the capture shows the flash from its start: the area
    // taken white, and nothing else.
    place.world.until_session(
        |session| session.desktop().flash().is_some(),
        "the frame after the capture",
    );
    assert!(near(place.world.pixel(1, 1), WHITE), "the area flashed");
    assert!(
        near(place.world.pixel(20, 20), background()),
        "outside the area"
    );
    // Each frame after draws it fainter, until one draws it no more. How
    // many frames fall within the flash is the machine's to say; the
    // fade's curve is held by the flash's own tests (`capture`).
    let shown = Cell::new(1.0_f32);
    place.world.until_session(
        |session| match session.desktop().flash() {
            Some((_, colour)) => {
                assert!(colour.alpha <= shown.get(), "the flash only fades");
                shown.set(colour.alpha);
                false
            }
            None => true,
        },
        "the frame after the flash",
    );
    assert!(
        near(place.world.pixel(1, 1), background()),
        "the flash is over"
    );
}

#[test]
fn a_caller_outside_the_units_allowed_is_denied_and_it_is_said() {
    let mut place = Place::in_unit(&OTHER);
    let answer = place.asked(&screen(false));
    let (name, text) = refusal(&answer);
    assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
    let process = format!(
        "process {} of user {} is admitted by none of the rules",
        std::process::id(),
        own_uid()
    );
    assert!(
        text.contains(&format!("may not call: {process}: not in ")),
        "{text}"
    );
    let noted = place.said_with_fields();
    let [(said, fields)] = noted.as_slice() else {
        panic!("one entry: {noted:?}");
    };
    assert_eq!(
        said,
        &(
            Priority::Notice,
            COMPOSITOR_CALL_REFUSED.id,
            format!("refused a call judged in 0.000 ms: {text}")
        )
    );
    // Why, as a word of its own, and the caller.
    assert_eq!(
        fields[1],
        (REFUSAL.word().to_owned(), "outside-the-units".to_owned())
    );
    assert_eq!(fields[0].0, CALLER.word());
    assert!(fields[0].1.starts_with(":1."), "{fields:?}");
    assert_eq!(place.interfaces.judging(), 0);
}

/// Verifies: REQ-COMPOSITOR-6. Technique: state-transition. Oracle: specification.
///
/// Roadmap M22.83 ("no capture while the session is locked ..., refused
/// as such"): a caller allowed asks while the session is locked, and is
/// refused as by a security restriction, the reason said and the refusal
/// in the journal; unlocked, the same call takes the picture.
#[test]
fn a_capture_asked_while_the_session_is_locked_is_denied_and_said_why() {
    let mut place = Place::in_unit(&ASKING);
    let mut locker = place.world.shell(ShellRole::Lock);
    let lock = place.world.as_guest(&mut locker, |world| {
        let lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
        // Shown and told `locked`: the lock may let go of the session.
        let surface = world.lock_surface(&lock, 0xff00_00ff);
        world.until(|told| told.lock == ["locked"], "the lock told locked");
        std::mem::forget(surface);
        lock
    });
    let (name, text) = refusal(&place.asked(&screen(false)));
    assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
    assert_eq!(text, "the session is locked");
    let said = place.said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Notice);
    assert!(said[0].2.ends_with(": the session is locked"), "{said:?}");
    place.world.as_guest(&mut locker, |world| {
        lock.unlock_and_destroy();
        world.until_session(|session| !session.desktop().is_locked(), "the unlock");
    });
    let (width, height, _) = picture(place.asked(&screen(false)));
    assert_eq!((width, height), (WIDTH, HEIGHT));
}

/// Verifies: REQ-COMPOSITOR-7. Technique: state-transition. Oracle: specification.
///
/// The turn between a picture handed over and its answer: in the loop, the
/// session's source delivers a picture read back, a client's request in
/// the same turn locks the session, and only then do the interfaces
/// answer (the security list's L13). The picture, taken and delivered
/// unlocked, is answered locked: denied, and said why -- the interfaces
/// hand nothing on that the session took before it last locked, whenever
/// the session delivered it.
#[test]
fn a_picture_delivered_before_the_lock_and_answered_after_it_is_denied_and_said_why() {
    let mut place = Place::in_unit(&ASKING);
    let mut locker = place.world.shell(ShellRole::Lock);
    let started_us = place.world.now_us();
    let serial = place.client.send(&screen(false), PATIENCE).expect("sent");
    let _question = place.manager_asked(started_us);
    let start = Instant::now();
    while place.interfaces.judging() > 0 {
        let left = PATIENCE.saturating_sub(start.elapsed());
        assert!(!left.is_zero(), "the call was not judged");
        readable(&[place.interfaces.as_fd(), place.interfaces.system()], left);
        place
            .interfaces
            .serve(&mut place.world.session, started_us)
            .unwrap_or_else(|error| panic!("served: {}", atomos_error::said(&error)));
    }
    // Started, and read back by the session's turn alone: its picture
    // delivered to the interfaces, the session unlocked.
    assert_eq!(place.world.session.capturing(), 1, "the capture started");
    while place.world.session.capturing() > 0 {
        let left = PATIENCE.saturating_sub(start.elapsed());
        assert!(!left.is_zero(), "the picture was not read back");
        readable(&[place.world.session.readbacks()], left);
        place.world.session.read_back();
    }
    assert!(!place.world.session.desktop().is_locked());
    // Locked before the interfaces' turn.
    place.world.as_guest(&mut locker, |world| {
        let lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
        let surface = world.lock_surface(&lock, 0xff00_00ff);
        world.until(|told| told.lock == ["locked"], "the lock told locked");
        std::mem::forget((lock, surface));
    });
    let now = place.world.now_us();
    let (name, text) = refusal(&place.answer_at(serial, now));
    assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
    assert_eq!(text, "the session locked since the capture was taken");
    let said = place.said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Notice);
    assert!(
        said[0]
            .2
            .ends_with(": the session locked since the capture was taken"),
        "{said:?}"
    );
}

#[test]
fn an_area_off_the_screen_and_a_capture_too_soon_are_refused() {
    let mut place = Place::in_unit(&ASKING);
    let (name, text) = refusal(&place.asked(&area(WIDTH.cast_signed() - 5, 0, 10, 10)));
    assert_eq!(name, "org.freedesktop.DBus.Error.InvalidArgs");
    assert_eq!(
        text,
        format!("the area of 10x10 at (315, 0) is not wholly on the screen of {WIDTH}x{HEIGHT}")
    );
    // Both on one clock: the second at the moment of the first.
    let at_us = place.world.now_us();
    let first = place.client.send(&screen(false), PATIENCE).expect("sent");
    let _first = picture(place.answer_at(first, at_us));
    let second = place.client.send(&screen(false), PATIENCE).expect("sent");
    let (name, text) = refusal(&place.answer_at(second, at_us));
    assert_eq!(name, "org.freedesktop.DBus.Error.LimitsExceeded");
    assert_eq!(
        text,
        "a capture was taken 0 microseconds ago and its flash still shows"
    );
    let said = place.said();
    assert_eq!(
        said.iter()
            .map(|(priority, message, _)| (*priority, *message))
            .collect::<Vec<_>>(),
        [
            (Priority::Notice, COMPOSITOR_SCREENSHOT_NOT_TAKEN.id),
            (Priority::Info, COMPOSITOR_SCREENSHOT_TAKEN.id),
            (Priority::Notice, COMPOSITOR_SCREENSHOT_NOT_TAKEN.id)
        ],
        "{said:?}"
    );
    // Whose call it did not answer.
    assert!(said[0].2.starts_with("took no picture for :1."), "{said:?}");
}

#[test]
fn a_capture_that_fails_is_answered_as_failed() {
    let mut place = Place::in_unit(&ASKING);
    // The whole judgment at one moment, which no turn stretches past its
    // bound.
    let at_us = place.world.now_us();
    let serial = place.client.send(&screen(false), PATIENCE).expect("sent");
    // Read and judged, not yet run: the compositor's screen is away.
    let start = Instant::now();
    let served = loop {
        let mut served = place.interfaces.read(at_us).expect("read");
        place.manager().serve();
        if let Some(served) = served.pop() {
            break served;
        }
        assert!(start.elapsed() < PATIENCE, "the call was not judged");
        let left = PATIENCE.saturating_sub(start.elapsed());
        let manager = &place.manager.as_ref().expect("a manager").connection;
        readable(
            &[
                place.interfaces.as_fd(),
                place.interfaces.system(),
                manager.as_fd(),
            ],
            left,
        );
    };
    assert_eq!(served.call.serial(), Some(serial));
    place
        .interfaces
        .answer(
            &served.call,
            served.judged_in,
            None,
            Err(capture::Error::Away),
        )
        .expect("answered");
    let answer = place.answer_at(serial, at_us);
    assert_eq!(
        refusal(&answer),
        (
            "org.freedesktop.DBus.Error.Failed".to_owned(),
            "the session is not in front of its seat".to_owned()
        )
    );
}

#[test]
fn one_call_of_a_sender_and_a_bounded_number_in_all_are_judged_at_once() {
    let mut place = Place::in_unit(&ASKING);
    // Every judgment at one moment, which no turn stretches past its bound.
    let at_us = place.world.now_us();
    // Two calls of one sender, both passed on before either is read: the
    // second is refused at once, the first runs once judged.
    let first = place.client.send(&screen(false), PATIENCE).expect("sent");
    let second = place.client.send(&screen(false), PATIENCE).expect("sent");
    passed_on(&mut place.client);
    let served = place.interfaces.read(at_us).expect("read");
    assert_eq!(served.len(), 0, "{served:?}");
    assert_eq!(place.interfaces.judging(), 1);
    let (name, text) = refusal(&place.answer_at(second, at_us));
    assert_eq!(name, "org.freedesktop.DBus.Error.LimitsExceeded");
    let sender = place.client.unique_name().to_string();
    assert_eq!(
        text,
        format!("a call of {sender} waits for its judgment already")
    );
    let _picture = picture(place.answer_at(first, at_us));
    assert_eq!(place.interfaces.judging(), 0);

    // JUDGING senders' calls wait for their judgment; the next is refused.
    let mut clients: Vec<Connection> = (0..=JUDGING).map(|_| place.client()).collect();
    let mut serials = Vec::new();
    for client in &mut clients {
        serials.push(client.send(&screen(false), PATIENCE).expect("sent"));
        passed_on(client);
    }
    let _served = place.interfaces.read(at_us).expect("read");
    let last = clients.last_mut().expect("a client");
    let start = Instant::now();
    let answer = std::iter::from_fn(|| {
        last.receive(PATIENCE.saturating_sub(start.elapsed()))
            .expect("received")
    })
    .find(|message| message.reply_serial() == serials.last().copied())
    .expect("no answer came");
    assert_eq!(
        refusal(&answer),
        (
            "org.freedesktop.DBus.Error.LimitsExceeded".to_owned(),
            format!("{JUDGING} calls wait for their judgment already")
        )
    );
}

/// The lock's state a client of the bus heard: the next `Changed` signal
/// of the lock's interface that reached `watcher`.
fn heard_changed(watcher: &mut Connection) -> bool {
    let start = Instant::now();
    loop {
        let left = PATIENCE.saturating_sub(start.elapsed());
        assert!(!left.is_zero(), "no change was signalled");
        let Some(message) = watcher.receive(left).expect("received") else {
            continue;
        };
        if message.kind() == Kind::Signal
            && message.member().map(ToString::to_string).as_deref() == Some(CHANGED)
        {
            return message.body().expect("a body")[0]
                .boolean()
                .expect("a boolean");
        }
    }
}

/// Whether the session is locked, as the lock's interface answers a client
/// in no unit allowed.
fn asked_locked(place: &mut Place) -> bool {
    let answer = place.asked(&call(PATH, Some(lock::INTERFACE), LOCKED, Vec::new()));
    assert_eq!(answer.kind(), Kind::MethodReturn, "{answer:?}");
    answer.body().expect("a body")[0]
        .boolean()
        .expect("a boolean")
}

/// Verifies: REQ-LOGIN-190. Technique: state-transition (unlocked, locked,
/// unlocked again). Oracle: D-20261230-1224-2 -- "locked" has one producer,
/// the compositor's own lock state, which every reader asks of it.
///
/// Breaker: the state signalled only at the first turn fails the change
/// heard at the lock.
#[test]
fn the_lock_is_answered_to_anybody_and_each_change_of_it_is_signalled() {
    let mut place = Place::in_unit(&OTHER);
    let mut watcher = place.client();
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .interface(lock::INTERFACE.word())
        .and_then(|rule| rule.member(CHANGED))
        .expect("a rule");
    watcher.add_match(&rule, PATIENCE).expect("matched");
    assert!(!asked_locked(&mut place));
    // Said once as the interfaces are first served.
    assert!(!heard_changed(&mut watcher));
    let mut locker = place.world.shell(ShellRole::Lock);
    let lock = place.world.as_guest(&mut locker, |world| {
        let lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
        // Shown and told `locked`: the lock may let go of the session.
        let surface = world.lock_surface(&lock, 0xff00_00ff);
        world.until(|told| told.lock == ["locked"], "the lock told locked");
        std::mem::forget(surface);
        lock
    });
    assert!(asked_locked(&mut place));
    assert!(heard_changed(&mut watcher));
    place.world.as_guest(&mut locker, |world| {
        lock.unlock_and_destroy();
        world.until_session(|session| !session.desktop().is_locked(), "the unlock");
    });
    assert!(!asked_locked(&mut place));
    assert!(!heard_changed(&mut watcher));
    // Nothing of the screen is said for it.
    assert_eq!(place.said(), Vec::new());
    let (name, _) = refusal(&place.asked(&call(PATH, Some(lock::INTERFACE), "Unlock", Vec::new())));
    assert_eq!(name, "org.freedesktop.DBus.Error.UnknownMethod");
    let (name, _) = refusal(&place.asked(&call(
        PATH,
        Some(lock::INTERFACE),
        LOCKED,
        vec![true.into()],
    )));
    assert_eq!(name, "org.freedesktop.DBus.Error.InvalidArgs");
}

#[test]
fn the_object_and_the_way_to_it_say_what_they_are() {
    let mut place = Place::in_unit(&OTHER);
    let introspect = |path: &str| call(path, Some(INTROSPECTABLE), "Introspect", Vec::new());
    let answer = place.asked(&introspect(PATH));
    assert_eq!(
        answer.body().expect("a body"),
        &[Value::from(INTROSPECTION)][..]
    );
    for (path, child) in [
        ("/", "de"),
        ("/de", "ts13"),
        ("/de/ts13/atomos", "Compositor"),
    ] {
        let answer = place.asked(&introspect(path));
        let xml = answer.body().expect("a body")[0]
            .string()
            .expect("a text")
            .to_owned();
        assert!(xml.contains(&format!("<node name=\"{child}\"/>")), "{xml}");
    }
    // Without its interface named, as busctl and gdbus may ask.
    let answer = place.asked(&call("/", None, "Introspect", Vec::new()));
    assert_eq!(answer.kind(), Kind::MethodReturn);
    for nowhere in ["/de/ts1", "/elsewhere", "/de/ts13/atomos/Compositor/below"] {
        let (name, text) = refusal(&place.asked(&introspect(nowhere)));
        assert_eq!(name, "org.freedesktop.DBus.Error.UnknownObject");
        assert_eq!(text, format!("no object is at {nowhere}"));
    }
    let ping = place.asked(&call(PATH, Some(PEER), "Ping", Vec::new()));
    assert_eq!(ping.kind(), Kind::MethodReturn);
    let ping = place.asked(&call("/", None, "Ping", Vec::new()));
    assert_eq!(ping.kind(), Kind::MethodReturn);
    // Nothing of the screen is told for any of it.
    assert_eq!(place.said(), Vec::new());
}

#[test]
fn what_the_object_does_not_have_is_answered_by_the_standard_errors() {
    let mut place = Place::in_unit(&OTHER);
    let cases = [
        (
            call(
                PATH,
                Some(ReverseDomainName::standard(
                    Standard::Gnome,
                    "org.gnome.Shell.Screenshot",
                )),
                "Screenshot",
                Vec::new(),
            ),
            "org.freedesktop.DBus.Error.UnknownInterface",
            format!("{PATH} has no interface org.gnome.Shell.Screenshot"),
        ),
        (
            call(PATH, Some(INTERFACE), "PickColor", Vec::new()),
            "org.freedesktop.DBus.Error.UnknownMethod",
            format!("the interface {INTERFACE} has no method PickColor"),
        ),
        (
            call(PATH, None, "FlashArea", Vec::new()),
            "org.freedesktop.DBus.Error.UnknownMethod",
            format!("the interface {INTERFACE} has no method FlashArea"),
        ),
        (
            call(PATH, Some(PEER), "Quit", Vec::new()),
            "org.freedesktop.DBus.Error.UnknownMethod",
            // Answered by the connection itself, which quotes nothing of the call.
            "the interface org.freedesktop.DBus.Peer has no such method".to_owned(),
        ),
        (
            call(PATH, Some(INTERFACE), SCREEN, vec![Value::from("yes")]),
            "org.freedesktop.DBus.Error.InvalidArgs",
            "Screen takes (b), not (s)".to_owned(),
        ),
        (
            call("/", Some(INTERFACE), SCREEN, vec![Value::Boolean(true)]),
            "org.freedesktop.DBus.Error.UnknownObject",
            "no object is at /".to_owned(),
        ),
    ];
    for (asked, name, text) in cases {
        assert_eq!(
            refusal(&place.asked(&asked)),
            (name.to_owned(), text),
            "{asked:?}"
        );
    }
    // None was judged: refused before the bus was asked who called.
    assert_eq!(place.interfaces.judging(), 0);
}

/// How many of `lines`, each its priority, the name of its message and its
/// text, say the interfaces stopped.
fn stops_said(lines: &[(Priority, &str, String)]) -> usize {
    lines
        .iter()
        .filter(|(_, message, _)| *message == COMPOSITOR_INTERFACES_STOPPED.id)
        .count()
}

/// Verifies: REQ-NAMESPACE-7. Technique: state-transition, the name
/// held by another connection, then a bus that ends. Oracle: observation,
/// the bus's answer to `RequestName`.
#[test]
fn the_name_is_held_once_and_a_bus_that_ends_ends_the_interfaces_in_the_loop() {
    let place = Place::in_unit(&ASKING);
    let refused = Interfaces::open(
        place.bus.address(),
        place.system.address(),
        Callers::new(own_uid(), Roots::machine(), ALLOWED),
    )
    .expect_err("the name is held");
    assert_eq!(
        atomos_error::said(&refused),
        "de.ts13.atomos.Compositor is held by another connection (RequestName answered 3)"
    );
    // In the session's loop: a call answered and its line said, then the
    // bus gone. The loop's turns read the session's clock, so the call is
    // one whose answer no judgment's bound can change: the second of a
    // sender, read at the turn that reads its first, refused at once while
    // the first waits on a manager that does not answer.
    let Place {
        mut world,
        interfaces,
        mut client,
        manager: _manager,
        mut bus,
        system: _system,
        directory: _directory,
    } = place;
    let mut event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    let lines = Rc::new(RefCell::new(Vec::new()));
    let heard = Rc::clone(&lines);
    interfaces::register(
        &event_loop.handle(),
        interfaces,
        move |entry: &Entry<'_>| {
            heard.borrow_mut().push(common::entry_named(entry));
        },
    )
    .expect("registered");
    let sender = client.unique_name().to_string();
    let _first = client.send(&screen(false), PATIENCE).expect("sent");
    let second = client.send(&screen(false), PATIENCE).expect("sent");
    passed_on(&mut client);
    let mut answer = None;
    dispatched_until(&mut event_loop, &mut world, || {
        answer = answered(&mut client, second);
        answer.is_some()
    });
    let why = format!("a call of {sender} waits for its judgment already");
    assert_eq!(
        refusal(&answer.expect("an answer")),
        (
            "org.freedesktop.DBus.Error.LimitsExceeded".to_owned(),
            why.clone()
        )
    );
    assert!(
        lines.borrow().contains(&(
            Priority::Notice,
            COMPOSITOR_CALL_REFUSED.id,
            format!("refused a call of {sender}: {why}")
        )),
        "{:?}",
        lines.borrow()
    );
    // More than a turn reads: the rest waits read, for the next turn.
    for _ in 0..=interfaces::BATCH {
        let _serial = client
            .send(&call(PATH, Some(PEER), "Ping", Vec::new()), PATIENCE)
            .expect("sent");
    }
    passed_on(&mut client);
    event_loop
        .dispatch(Some(Duration::ZERO), &mut world.session)
        .expect("a turn");
    // The bus gone before that next turn: both the waiting and the socket
    // bring the end, said once.
    bus.stop();
    let start = Instant::now();
    while stops_said(&lines.borrow()) == 0 {
        assert!(start.elapsed() < PATIENCE, "the end was not said");
        // The loop waits for the bus's end on its socket.
        event_loop
            .dispatch(
                Some(PATIENCE.saturating_sub(start.elapsed())),
                &mut world.session,
            )
            .expect("a turn");
    }
    for _ in 0..3 {
        event_loop
            .dispatch(Some(Duration::ZERO), &mut world.session)
            .expect("a turn");
    }
    assert_eq!(stops_said(&lines.borrow()), 1, "{:?}", lines.borrow());
    let last = lines.borrow().last().cloned();
    // The socket's end read, or an answer written to it: either is the
    // bus's failure.
    assert!(
        last.as_ref()
            .is_some_and(|(priority, message, line)| *priority == Priority::Error
                && *message == COMPOSITOR_INTERFACES_STOPPED.id
                && line.contains("the session's bus failed: ")),
        "{last:?}"
    );
    // Nothing of theirs is left in the loop: the sources removed, the
    // closure that says their lines dropped with them.
    assert_eq!(Rc::strong_count(&lines), 1, "a source of theirs is left");
}

/// Verifies: REQ-NAMESPACE-7. Technique: partition, a bus whose policy
/// lets no one own a name, as a system bus does. Oracle: observation, the
/// bus's own refusal.
#[test]
fn a_bus_that_refuses_the_name_is_said_as_it_refused_it() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-compositor-")
        .tempdir()
        .expect("a directory of the test's own");
    // The socket reached through the directory's descriptor, so that the
    // path stays within a socket address's bound wherever the test runs.
    let held = std::fs::File::open(directory.path()).expect("the directory");
    let address = format!("/proc/self/fd/{}/bus", held.as_raw_fd());
    let listener = UnixListener::bind(&address).expect("listening");
    // Not blocking, as the launcher or systemd hands a listener to the bus.
    listener.set_nonblocking(true).expect("not blocking");
    let options = Options {
        guid: Guid::new([0x5a; 16]),
        machine_id: None,
        monitoring: Monitoring::Refused,
        policy: Policy::of(Scope::System),
        limits: Limits::default(),
        activatable: std::collections::BTreeSet::new(),
        own_uid: own_uid(),
        own_pid: std::process::id(),
    };
    // The bus admits its connections by this process's limit of open
    // descriptors: room for a connection's whole read first.
    atomos_testkit::descriptors::room_for(atomos_bus::broker::CONNECTION_DESCRIPTORS);
    let (stop, stopped) = UnixStream::pair().expect("a pair");
    let serving = std::thread::spawn(move || {
        atomos_bus::event_loop::Bus::new(
            listener.into(),
            Broker::new(options, atomos_bus::program::descriptor_limit()),
        )
        .and_then(|mut bus| {
            bus.run(&mut atomos_bus::event_loop::Local::new(
                stopped.into(),
                &mut |_, _| {},
            ))
        })
    });
    // The session's bus refuses first: the system bus is never asked.
    let refused = Interfaces::open(
        &format!("unix:path={address}"),
        &format!("unix:path={address}.system"),
        Callers::new(own_uid(), Roots::machine(), ALLOWED),
    )
    .expect_err("the name is refused");
    assert!(
        matches!(
            &refused,
            interfaces::Error::Bus(atomos_dbus::connection::Error::Refused { name, .. })
                if name == "org.freedesktop.DBus.Error.AccessDenied"
        ),
        "{}",
        atomos_error::said(&refused)
    );
    drop(stop);
    serving
        .join()
        .expect("the bus's thread")
        .expect("the bus ran to its stop");
}

/// Verifies: REQ-LOGIN-190. Technique: state-transition, in the session's
/// loop. Oracle: D-20261230-1224-2 -- every reader hears the compositor's
/// own lock; the session wakes the interfaces at each change of it, and
/// their turn signals it, though no call comes.
///
/// Breaker: the session not waking the interfaces at a change of the lock:
/// no turn of theirs comes, and nothing is signalled.
#[test]
fn in_the_session_s_loop_a_change_of_the_lock_is_signalled_with_no_call() {
    let Place {
        mut world,
        interfaces,
        client: _client,
        manager: _manager,
        system: _system,
        bus,
        directory: _directory,
    } = Place::in_unit(&OTHER);
    let mut watcher = Connection::open(bus.address(), PATIENCE).expect("a watcher");
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .interface(lock::INTERFACE.word())
        .and_then(|rule| rule.member(CHANGED))
        .expect("a rule");
    watcher.add_match(&rule, PATIENCE).expect("matched");
    let mut event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    interfaces::register(&event_loop.handle(), interfaces, |_: &Entry<'_>| {}).expect("registered");
    // The first turn, which the registration brings, says the lock once.
    event_loop
        .dispatch(Some(PATIENCE), &mut world.session)
        .expect("a turn");
    assert!(!heard_changed(&mut watcher));
    let mut locker = world.shell(ShellRole::Lock);
    let _lock = world.as_guest(&mut locker, |world| {
        let lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
        lock
    });
    // The session's turn that locked woke the interfaces' turn.
    event_loop
        .dispatch(Some(PATIENCE), &mut world.session)
        .expect("a turn");
    assert!(heard_changed(&mut watcher));
}

#[test]
fn in_the_session_s_loop_a_capture_is_answered_at_the_turn_its_read_back_brings() {
    // The compositor's thread never waits for the GPU (roadmap M22.81):
    // the call judged, its picture drawn and its read back started, the
    // turn ends; the read backs' descriptor brings the session's source,
    // which keeps the pixels and pings the interfaces, whose turn answers.
    // Every step by a source of the loop -- the test's manager answers by
    // one, and the client reads its answer by one -- none by the test
    // between turns: a socket outside the loop would leave its turn to the
    // end of the wait.
    let Place {
        mut world,
        interfaces,
        mut client,
        manager,
        bus: _bus,
        system: _system,
        directory: _directory,
    } = Place::in_unit(&ASKING);
    let manager = Rc::new(RefCell::new(manager.expect("a manager")));
    let _window = world.shown(100, 80, 0xff33_6699);
    let mut event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    session::watch_read_backs(&event_loop.handle(), &world.session).expect("watched");
    let _answering = manager_in_the_loop(&event_loop.handle(), &manager);
    let lines = Rc::new(RefCell::new(Vec::new()));
    let heard = Rc::clone(&lines);
    interfaces::register(
        &event_loop.handle(),
        interfaces,
        move |entry: &Entry<'_>| {
            heard.borrow_mut().push(common::entry_named(entry));
        },
    )
    .expect("registered");
    let serial = client.send(&screen(true), PATIENCE).expect("sent");
    let answer = Rc::new(RefCell::new(None));
    let taking = Rc::clone(&answer);
    let socket = client.as_fd().try_clone_to_owned().expect("a copy");
    event_loop
        .handle()
        .insert_source(
            Generic::<_, std::convert::Infallible>::new(socket),
            move |_, _: &mut Session<Headless>| {
                let taken = answered(&mut client, serial);
                let done = taken.is_some();
                *taking.borrow_mut() = taken;
                Ok(if done {
                    PostAction::Remove
                } else {
                    PostAction::Continue
                })
            },
        )
        .expect("the client in the loop");
    dispatched_until(&mut event_loop, &mut world, || answer.borrow().is_some());
    let (width, height, pixels) = picture(answer.take().expect("an answer"));
    assert_eq!((width, height), (WIDTH, HEIGHT));
    let shown = world.session.screen().read().expect("the screen");
    assert!(
        pixels == shown,
        "the picture is the screen, the pointer in it"
    );
    let said = lines.borrow();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        (said[0].0, said[0].1),
        (Priority::Info, COMPOSITOR_SCREENSHOT_TAKEN.id)
    );
    let line = &said[0].2;
    assert!(
        line.starts_with(&format!("took a picture of {WIDTH}x{HEIGHT} for :1.")),
        "{line}"
    );
    assert!(line.contains(", judged in "), "{line}");
    assert!(line.contains(" ms, read back in "), "{line}");
    assert!(line.ends_with(" ms"), "{line}");
}

#[test]
fn a_picture_s_line_says_how_long_its_read_back_took_from_the_turn_that_started_it() {
    // The call judged, and its read back started, at a turn of one time;
    // its picture answered at a turn of another: the line says the time
    // between the two, as the session's clock read it at each.
    let mut place = Place::in_unit(&ASKING);
    let started_us = place.world.now_us();
    let read_us = started_us + 1_234_567;
    let serial = place.client.send(&screen(false), PATIENCE).expect("sent");
    let _question = place.manager_asked(started_us);
    let start = Instant::now();
    while place.interfaces.judging() > 0 {
        let left = PATIENCE.saturating_sub(start.elapsed());
        assert!(!left.is_zero(), "the call was not judged");
        readable(&[place.interfaces.as_fd(), place.interfaces.system()], left);
        place
            .interfaces
            .serve(&mut place.world.session, started_us)
            .unwrap_or_else(|error| panic!("served: {}", atomos_error::said(&error)));
    }
    let (width, height, _) = picture(place.answer_at(serial, read_us));
    assert_eq!((width, height), (WIDTH, HEIGHT));
    let said = place.said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].1, COMPOSITOR_SCREENSHOT_TAKEN.id, "{said:?}");
    assert!(
        said[0]
            .2
            .ends_with(", judged in 0.000 ms, read back in 1234.567 ms"),
        "{said:?}"
    );
}

#[test]
fn a_bus_that_ends_while_a_capture_is_read_back_leaves_nothing_of_the_interfaces_once_it_is() {
    // The interfaces end with a capture on its way: the capture's ping,
    // which the session holds, keeps their turn in the loop until its read
    // back ends -- the picture dropped as it is delivered, nobody taking
    // it -- and then nothing of them is left (decision 0219, its bounds).
    let Place {
        mut world,
        interfaces,
        mut client,
        manager,
        mut bus,
        system: _system,
        directory: _directory,
    } = Place::in_unit(&ASKING);
    let manager = Rc::new(RefCell::new(manager.expect("a manager")));
    let mut event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    let handle = event_loop.handle();
    let lines = Rc::new(RefCell::new(Vec::new()));
    let heard = Rc::clone(&lines);
    interfaces::register(&handle, interfaces, move |entry: &Entry<'_>| {
        heard.borrow_mut().push(common::entry_named(entry));
    })
    .expect("registered");
    // The manager answers at the turn its socket brings. The read back's
    // first step is told and not taken on: no source of the session's
    // takes it yet, only the interfaces' next turn would.
    let answering = manager_in_the_loop(&handle, &manager);
    let told = Rc::new(Cell::new(false));
    let telling = Rc::clone(&told);
    let readbacks = world
        .session
        .readbacks()
        .try_clone_to_owned()
        .expect("a copy");
    handle
        .insert_source(
            Generic::<_, std::convert::Infallible>::new(readbacks),
            move |_, _: &mut Session<Headless>| {
                telling.set(true);
                Ok(PostAction::Remove)
            },
        )
        .expect("the read backs watched once");
    let serial = client.send(&screen(false), PATIENCE).expect("sent");
    dispatched_until(&mut event_loop, &mut world, || told.get());
    assert!(
        answered(&mut client, serial).is_none(),
        "the capture is on its way"
    );
    // The bus gone: the manager's socket out of the loop first, then the
    // end said once.
    handle
        .remove(answering)
        .expect("the manager out of the loop");
    bus.stop();
    dispatched_until(&mut event_loop, &mut world, || {
        lines
            .borrow()
            .iter()
            .any(|(_, message, _)| *message == COMPOSITOR_INTERFACES_STOPPED.id)
    });
    // Ended, their turn is held by the capture's ping alone.
    assert_eq!(Rc::strong_count(&lines), 2, "{:?}", lines.borrow());
    // The read back taken on to its end: delivered to nobody, its ping
    // dropped, and their turn gone with its source.
    session::watch_read_backs(&handle, &world.session).expect("watched");
    dispatched_until(&mut event_loop, &mut world, || {
        Rc::strong_count(&lines) == 1
    });
    assert!(
        lines
            .borrow()
            .iter()
            .all(|(_, message, _)| *message != COMPOSITOR_SCREENSHOT_TAKEN.id),
        "{:?}",
        lines.borrow()
    );
}

#[test]
fn an_answer_of_another_connection_with_the_question_s_serial_is_passed_over() {
    // The caller is in no unit allowed; a second connection answers every
    // serial the compositor's question may have, as an error: were any of
    // them taken for the bus's, the call would be refused as untold.
    let mut place = Place::in_unit(&OTHER);
    the_bus_drops_a_reply_nobody_asked_for(&place);
    let mut forger = place.client();
    let compositor = forger
        .name_owner(NAME.word(), PATIENCE)
        .expect("asked")
        .expect("the compositor holds its name")
        .to_string();
    let serial = place.client.send(&screen(false), PATIENCE).expect("sent");
    passed_on(&mut place.client);
    for forged in 1..=32 {
        let question =
            Message::method_call(atomos_dbus::specified::BUS_PATH, "GetConnectionCredentials")
                .and_then(|call| call.with_sender(&compositor))
                .expect("a call");
        let question = Message::read(
            &question
                .encode(NonZeroU32::new(forged).expect("not zero"))
                .expect("encoded"),
        )
        .expect("read");
        let lie = Message::error(&question, FAILED, "forged").expect("an error");
        let _sent = forger.send(&lie, PATIENCE).expect("sent");
    }
    passed_on(&mut forger);
    let (name, text) = refusal(&place.answer(serial));
    assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
    assert!(
        text.contains(&format!(
            "may not call: process {} of user {} is admitted by none of the rules: not in ",
            std::process::id(),
            own_uid()
        )),
        "the bus's own answer judged: {text}"
    );
}

#[test]
fn a_caller_in_a_unit_made_at_run_time_or_read_from_outside_usr_is_denied() {
    // `systemd-run --user --unit=atomos-asking.service ./grab`: the unit's
    // group and name are the allowed one's, the manager knows better.
    let transient = Unit {
        transient: true,
        fragment: "/run/user/1000/systemd/transient/atomos-asking.service",
        drop_ins: &[],
    };
    let changed = Unit {
        drop_ins: &[
            "/usr/lib/systemd/user/service.d/10-timeout-abort.conf",
            "/home/person/.config/systemd/user/atomos-asking.service.d/grab.conf",
        ],
        ..INSTALLED
    };
    for (unit, why) in [
        (
            transient,
            "is transient: made at run time, not installed".to_owned(),
        ),
        (
            SHADOWED,
            "is read from \"/home/person/.config/systemd/user/atomos-asking.service\", not from under /usr".to_owned(),
        ),
        (
            changed,
            "is read from \"/home/person/.config/systemd/user/atomos-asking.service.d/grab.conf\", not from under /usr".to_owned(),
        ),
    ] {
        let mut place = Place::managed(&ASKING, Some(unit));
        let sender = place.client.unique_name().to_string();
        let (name, text) = refusal(&place.asked(&screen(false)));
        assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
        assert_eq!(text, format!("{sender}'s unit atomos-asking.service {why}"));
        assert_eq!(
            place.said(),
            vec![(
                Priority::Notice,
                COMPOSITOR_CALL_REFUSED.id,
                format!("refused a call judged in 0.000 ms: {text}")
            )]
        );
        // The manager was asked by its own name for the unit's object.
        let asked = place.manager().asked.pop().expect("the manager asked");
        assert_eq!(
            asked.path().map(ToString::to_string),
            Some(UnitPath::of("atomos-asking.service").to_string())
        );
        assert_eq!(place.interfaces.judging(), 0);
    }
}

#[test]
fn with_no_manager_on_the_bus_every_privileged_call_is_denied() {
    let mut place = Place::managed(&ASKING, None);
    let sender = place.client.unique_name().to_string();
    let (name, text) = refusal(&place.asked(&screen(false)));
    assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
    assert!(
        text.starts_with(&format!(
            "the person's manager of {sender}'s unit atomos-asking.service was not anchored: the \
             session's bus named no holder of systemd's name: the call was refused as \
             org.freedesktop.DBus.Error.NameHasNoOwner: "
        )),
        "{text}"
    );
    let noted = place.said_with_fields();
    assert_eq!(
        noted.first().map(|(_, fields)| fields[1].clone()),
        Some((REFUSAL.word().to_owned(), "manager-unheld".to_owned()))
    );
}

/// Requirement: the unit is asked only of the holder of systemd's name
/// that the system's manager names the person's manager, every other
/// holder refused with its word (attack-r19-1; decisions 0216 and 0219;
/// REQ-PERM-98; R22.35). Technique: decision table at the compositor's
/// seam -- the holder (the person's manager; a program of hers, which the
/// system's manager does not name) by the manager's state (running,
/// `MainPID` 0, no unit loaded). Nobody holding the name, and a manager
/// executed anew, are the tests beside it; another user's holder and a
/// number reused reach the seam as this table's program of hers -- a
/// process other than the one PID 1 names, by its pidfs identity -- and
/// are the anchoring's own rows (`atomos_systemd_client::anchor`).
/// Oracle: the brief's verdicts
/// -- a picture for the manager running, a refusal said with its word for
/// each other row, and the holder never asked of the unit then.
#[test]
fn the_unit_is_asked_only_of_the_holder_the_system_s_manager_names_hers() {
    let other = atomos_testkit::run::command("sleep")
        .arg("60")
        .spawn()
        .expect("another program");
    // The holder is the test's process: named, it is the person's manager;
    // another process named, it is a program of hers that took the name.
    let rows = [
        (std::process::id(), true, None),
        (other.id(), true, Some("impostor")),
        (0, true, Some("manager-stopped")),
        (std::process::id(), false, Some("manager-unloaded")),
    ];
    for (main, loaded, word) in rows {
        let mut place = Place::in_unit(&ASKING);
        place.system.names(main);
        place.system.loads(loaded);
        let sender = place.client.unique_name().to_string();
        let answer = place.asked(&screen(false));
        let noted = place.said_with_fields();
        let Some(word) = word else {
            assert_eq!(answer.kind(), Kind::MethodReturn, "{noted:?}");
            assert_eq!(noted[0].0.1, COMPOSITOR_SCREENSHOT_TAKEN.id);
            continue;
        };
        let (name, text) = refusal(&answer);
        assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied", "{word}");
        assert!(
            text.starts_with(&format!(
                "the person's manager of {sender}'s unit atomos-asking.service was not anchored: "
            )),
            "{text}"
        );
        assert_eq!(
            noted.first().map(|(_, fields)| fields[1].clone()),
            Some((REFUSAL.word().to_owned(), word.to_owned())),
            "{noted:?}"
        );
        // The holder was never asked what the unit is.
        assert_eq!(place.manager().asked.len(), 0, "{word}");
        assert_eq!(place.interfaces.judging(), 0);
    }
    let mut other = other;
    other.kill().expect("killed");
    other.wait().expect("reaped");
}

/// Requirement: a manager executed anew -- the same process, under another
/// unique name -- is anchored anew and asked by its new name: nothing of an
/// earlier anchoring is kept (attack-r19-1; decision 0216). Technique: the
/// decision table's row of a re-executed manager at the compositor's seam.
/// Oracle: the brief -- each call anchors the holder PID 1 names now.
#[test]
fn a_manager_executed_anew_is_anchored_anew_and_asked_by_its_new_name() {
    let mut place = Place::in_unit(&ASKING);
    let answer = place.asked(&screen(false));
    assert_eq!(answer.kind(), Kind::MethodReturn, "{:?}", place.said());
    let before = place.manager().connection.unique_name().to_string();
    place.manager = None;
    let start = Instant::now();
    while place
        .client
        .name_owner("org.freedesktop.systemd1", PATIENCE)
        .expect("the bus answered")
        .is_some()
    {
        // Each question is a round trip of the bus's: no spin.
        assert!(start.elapsed() < PATIENCE, "systemd's name was not let go");
    }
    place.manager = Some(Manager::start(&place.bus, INSTALLED));
    assert_ne!(place.manager().connection.unique_name().to_string(), before);
    flash_waited_out(&mut place.world);
    let answer = place.asked(&screen(false));
    assert_eq!(answer.kind(), Kind::MethodReturn, "{:?}", place.said());
    assert_eq!(place.manager().asked.len(), 1, "the new name was asked");
}

#[test]
fn an_answer_of_another_connection_to_the_manager_s_question_is_passed_over() {
    // The manager says the unit is transient, and answers late; a forger
    // answers the very question first, saying the unit is installed.
    let mut place = Place::managed(
        &ASKING,
        Some(Unit {
            transient: true,
            ..INSTALLED
        }),
    );
    place.manager().answering = false;
    the_bus_drops_a_reply_nobody_asked_for(&place);
    let at_us = place.world.now_us();
    let serial = place.client.send(&screen(false), PATIENCE).expect("sent");
    let question = place.manager_asked(at_us);
    let mut forger = place.client();
    let _forged = forger
        .send(&told(&question, &INSTALLED), PATIENCE)
        .expect("sent");
    passed_on(&mut forger);
    let served = place.interfaces.read(at_us).expect("read");
    assert_eq!(served.len(), 0, "the forged answer judged nothing");
    assert_eq!(place.interfaces.judging(), 1);
    let truth = place.manager().told(&question);
    let _told = place
        .manager()
        .connection
        .send(&truth, PATIENCE)
        .expect("sent");
    let (name, text) = refusal(&place.answer_at(serial, at_us));
    assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
    assert!(
        text.ends_with("is transient: made at run time, not installed"),
        "{text}"
    );
}

/// [`JUDGED_WITHIN`] in the session clock's microseconds.
fn judged_within_us() -> i64 {
    i64::try_from(JUDGED_WITHIN.as_micros()).expect("microseconds")
}

#[test]
fn a_judgment_not_done_in_time_is_refused_at_the_next_turn_whatever_comes_late() {
    // An attacker who stalls the person's manager -- or a manager that
    // hangs -- gains nothing: the call waits out the bound and is refused,
    // and an answer that comes after judges nothing, though it says the
    // unit is installed.
    let mut place = Place::in_unit(&ASKING);
    place.manager().answering = false;
    let at_us = place.world.now_us();
    let sender = place.client.unique_name().to_string();
    let serial = place.client.send(&screen(false), PATIENCE).expect("sent");
    let question = place.manager_asked(at_us);
    // At the bound it still waits.
    let served = place
        .interfaces
        .read(at_us + judged_within_us())
        .expect("read");
    assert_eq!((served.len(), place.interfaces.judging()), (0, 1));
    // Past it, the manager's answer -- the one message that brings the
    // turn -- comes too late to judge: the call is refused.
    let late = place.manager().told(&question);
    let _late = place
        .manager()
        .connection
        .send(&late, PATIENCE)
        .expect("sent");
    passed_on(&mut place.manager().connection);
    let past = at_us + judged_within_us() + 1;
    let served = place.interfaces.read(past).expect("read");
    assert_eq!((served.len(), place.interfaces.judging()), (0, 0));
    let (name, text) = refusal(&place.answer_at(serial, past));
    assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
    // It says which answer it waited for, and since when: the two
    // questions of the bus took no time of the session's clock.
    assert_eq!(
        text,
        format!(
            "the judgment of {sender}'s call took longer than 12000.000 ms: the manager's answer \
             of what the sender's unit is was not read 12000.001 ms after it was asked, 0.000 ms \
             into the judgment"
        )
    );
    assert_eq!(
        place.said(),
        vec![(
            Priority::Notice,
            COMPOSITOR_CALL_REFUSED.id,
            format!("refused a call judged in 12000.001 ms: {text}")
        )]
    );
}

/// The answer to a call of the client in a unit the manager, stalled, says
/// is `unit` only after `stalled` of the real clock; and the lines it said.
/// The compositor serves each time its sockets bring something during
/// the stall, each turn reading the session's clock as the test moves it
/// -- the call's moment plus the stall gone by, never past `stalled` --
/// and once more at the stall's end on the session's clock, before the
/// manager answers: no judgment is given while the manager is silent,
/// past its bound too, and a loaded machine's late turn stretches none.
fn judged_by_a_stalled_manager(
    unit: Unit,
    stalled: Duration,
) -> (Message, Vec<(Priority, &'static str, String)>) {
    let stalled_us = i64::try_from(stalled.as_micros()).expect("microseconds");
    let mut place = Place::managed(&ASKING, Some(unit));
    let at_us = place.world.now_us();
    place.manager().answering = false;
    let serial = place.client.send(&screen(false), PATIENCE).expect("sent");
    let question = place.manager_asked(at_us);
    // The stall is the case's subject: the session serves what its sockets
    // bring until it ends, waiting on them with the stall's time left.
    let stall = Instant::now();
    let stall_ends = stall + stalled;
    while Instant::now() < stall_ends {
        let gone_us = i64::try_from(stall.elapsed().as_micros()).expect("microseconds");
        place
            .interfaces
            .serve(&mut place.world.session, at_us + gone_us.min(stalled_us))
            .expect("served");
        assert!(
            answered(&mut place.client, serial).is_none(),
            "answered while the manager was stalled"
        );
        readable(
            &[place.interfaces.as_fd(), place.client.as_fd()],
            stall_ends.saturating_duration_since(Instant::now()),
        );
    }
    // The whole stall on the session's clock, past the judgment's bound,
    // and still no answer while the manager is silent.
    place
        .interfaces
        .serve(&mut place.world.session, at_us + stalled_us)
        .expect("served");
    assert!(
        answered(&mut place.client, serial).is_none(),
        "answered at the stall's end, before the manager said anything"
    );
    let told = place.manager().told(&question);
    let _told = place
        .manager()
        .connection
        .send(&told, PATIENCE)
        .expect("sent");
    let answer = place.answer_at(serial, at_us + stalled_us);
    (answer, place.said())
}

#[test]
fn a_manager_stalled_past_a_second_still_judges_by_what_it_says() {
    // The person's manager answers 1.5 s late, past the second a judgment
    // was once given (calccaret, 2026-12-22): an installed unit's caller
    // takes its picture, the judgment's time said with it -- the stall
    // itself, the bus's two questions taking none of the session's clock.
    let stalled = Duration::from_millis(1_500);
    let (answer, said) = judged_by_a_stalled_manager(INSTALLED, stalled);
    let (width, height, _) = picture(answer);
    assert_eq!((width, height), (WIDTH, HEIGHT));
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].1, COMPOSITOR_SCREENSHOT_TAKEN.id, "{said:?}");
    assert!(
        said[0]
            .2
            .ends_with(", judged in 1500.000 ms, read back in 0.000 ms"),
        "{said:?}"
    );
    // A caller of a unit of the person's, shadowing the image's: refused by
    // what the manager says, however late it says it.
    let (answer, said) = judged_by_a_stalled_manager(SHADOWED, stalled);
    let (name, text) = refusal(&answer);
    assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
    assert!(
        text.ends_with(
            "'s unit atomos-asking.service is read from \"/home/person/.config/systemd/user/\
             atomos-asking.service\", not from under /usr"
        ),
        "{text}"
    );
    // Refused only once the manager said so, the time it took said too.
    assert_eq!(
        said,
        vec![(
            Priority::Notice,
            COMPOSITOR_CALL_REFUSED.id,
            format!("refused a call judged in 1500.000 ms: {text}")
        )]
    );
}

/// The answer to a call of the client in a unit the manager says is
/// `unit`, every answer in within milliseconds but read only at the
/// bound, by a turn of a loaded machine; and the lines it said.
fn judged_by_a_late_turn(unit: Unit) -> (Message, Vec<(Priority, &'static str, String)>) {
    let mut place = Place::managed(&ASKING, Some(unit));
    let at_us = place.world.now_us();
    place.manager().answering = false;
    let serial = place.client.send(&screen(false), PATIENCE).expect("sent");
    let question = place.manager_asked(at_us);
    let told = place.manager().told(&question);
    let _told = place
        .manager()
        .connection
        .send(&told, PATIENCE)
        .expect("sent");
    passed_on(&mut place.manager().connection);
    let answer = place.answer_at(serial, at_us + judged_within_us());
    (answer, place.said())
}

#[test]
fn answers_come_in_time_but_read_late_by_a_loaded_turn_still_judge() {
    // A loaded machine: every answer came within milliseconds, but the
    // compositor's thread turned only at the bound -- its frames, the
    // other processes before it. The call is judged by the answers: an
    // installed unit's caller served, a shadowed one's refused by its unit.
    let (answer, said) = judged_by_a_late_turn(INSTALLED);
    let (width, height, _) = picture(answer);
    assert_eq!((width, height), (WIDTH, HEIGHT));
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].1, COMPOSITOR_SCREENSHOT_TAKEN.id, "{said:?}");
    assert!(
        said[0]
            .2
            .ends_with(", judged in 12000.000 ms, read back in 0.000 ms"),
        "{said:?}"
    );
    let (answer, said) = judged_by_a_late_turn(SHADOWED);
    let (name, text) = refusal(&answer);
    assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
    assert!(
        text.ends_with(
            "'s unit atomos-asking.service is read from \"/home/person/.config/systemd/user/\
             atomos-asking.service\", not from under /usr"
        ),
        "{text}"
    );
    assert_eq!(
        said,
        vec![(
            Priority::Notice,
            COMPOSITOR_CALL_REFUSED.id,
            format!("refused a call judged in 12000.000 ms: {text}")
        )]
    );
}

#[test]
fn a_caller_that_left_its_unit_while_the_manager_was_asked_is_refused() {
    // Judged in the unit by its pidfd, then out of it by the time the
    // manager says the unit is installed: the transient unit of the name
    // stopped and the image's started in its place.
    let mut place = Place::in_unit(&ASKING);
    place.manager().answering = false;
    let at_us = place.world.now_us();
    let serial = place.client.send(&screen(false), PATIENCE).expect("sent");
    let question = place.manager_asked(at_us);
    place.moved(&ASKING, &OTHER);
    let installed = place.manager().told(&question);
    let _told = place
        .manager()
        .connection
        .send(&installed, PATIENCE)
        .expect("sent");
    let (name, text) = refusal(&place.answer_at(serial, at_us));
    assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
    assert!(
        text.contains(&format!(
            "may not call: process {} of user {} is admitted by none of the rules: not in ",
            std::process::id(),
            own_uid()
        )),
        "{text}"
    );
}

/// A place whose interfaces asked the bus who sent a call of the client, at
/// `at_us`, and have the bus's answer waiting unread on their socket. The
/// order is the test's own: the call is the last of the [`interfaces::BATCH`]
/// messages one read takes, so that the read that sends the question reads
/// nothing after it, whenever the bus answers; the answer is then waited
/// for on the socket.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn the_bus_s_answer_unread() -> (Place, i64) {
    let mut place = Place::in_unit(&ASKING);
    let at_us = place.world.now_us();
    // What the bus sent the interfaces before the client's first call --
    // the names' acquisition -- read with that call's answer.
    let ping = call(PATH, Some(PEER), "Ping", Vec::new());
    assert_eq!(place.asked(&ping).kind(), Kind::MethodReturn);
    for _ in 1..interfaces::BATCH {
        let _serial = place.client.send(&ping, PATIENCE).expect("sent");
    }
    let _serial = place.client.send(&screen(false), PATIENCE).expect("sent");
    passed_on(&mut place.client);
    let served = place.interfaces.read(at_us).expect("read");
    assert_eq!((served.len(), place.interfaces.judging()), (0, 1));
    assert!(!place.interfaces.pending(), "a message read after the call");
    let waited = atomos_syscall::time::Timespec::from(PATIENCE);
    let mut polled = [atomos_syscall::event::PollFd::new(
        &place.interfaces,
        atomos_syscall::event::PollFlags::IN,
    )];
    let _ready = atomos_syscall::event::poll(&mut polled, Some(&waited)).expect("polled");
    assert!(
        polled[0]
            .revents()
            .contains(atomos_syscall::event::PollFlags::IN),
        "the bus did not answer"
    );
    (place, at_us)
}

#[test]
fn a_bus_gone_while_a_call_is_judged_stops_the_interfaces_at_their_next_question() {
    // The call read, the bus asked about its sender; then the bus's answer
    // waits on the socket, and the bus is gone before it is read.
    let (mut place, at_us) = the_bus_s_answer_unread();
    // A call of the client's behind the answer, which the interfaces do
    // not come to.
    let ping = call(PATH, Some(PEER), "Ping", Vec::new());
    let _serial = place.client.send(&ping, PATIENCE).expect("sent");
    passed_on(&mut place.client);
    place.bus.stop();
    // The answer is read and the caller judged; the question it leads to
    // cannot be sent -- the bus is gone, its socket's write refused with
    // EPIPE -- and the interfaces stop there, with nothing left waiting: no
    // refusal, whose answer would fail to send as well, and the call behind
    // the answer unread.
    let failed = place
        .interfaces
        .read(at_us)
        .expect_err("the next question is not sent");
    assert!(
        matches!(
            failed,
            interfaces::Error::Bus(atomos_dbus::connection::Error::Closed)
        ),
        "{failed:?}"
    );
    assert_eq!(place.interfaces.judging(), 0);
    assert_eq!(place.interfaces.take_said(), Vec::new());
    assert!(
        place.interfaces.pending() || unread(&place.interfaces),
        "the interfaces read on past the question they could not send"
    );
}

/// Whether bytes wait unread on `socket`: read, and left to be read again.
fn unread(socket: &impl std::os::fd::AsFd) -> bool {
    let mut byte = [0_u8; 1];
    atomos_syscall::io::retry_on_intr(|| {
        atomos_syscall::net::recv(
            socket,
            &mut byte,
            atomos_syscall::net::RecvFlags::PEEK | atomos_syscall::net::RecvFlags::DONTWAIT,
        )
    })
    .is_ok_and(|(came, _)| came > 0)
}

#[test]
fn ended_the_interfaces_let_go_of_their_name_whoever_holds_their_socket() {
    // The loop's source holds a copy of the socket: the end shuts it, so
    // the bus lets go of the name at once, not when the copy is closed.
    let place = Place::in_unit(&ASKING);
    let kept = std::os::fd::AsFd::as_fd(&place.interfaces)
        .try_clone_to_owned()
        .expect("a copy");
    let Place {
        interfaces,
        mut client,
        bus: _bus,
        system: _system,
        ..
    } = place;
    // The bus says when the name's owner changes: to none.
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .sender("org.freedesktop.DBus")
        .and_then(|rule| rule.member("NameOwnerChanged"))
        .and_then(|rule| rule.argument(0, NAME.word()))
        .expect("a rule");
    client.add_match(&rule, PATIENCE).expect("the rule added");
    interfaces.end();
    let start = Instant::now();
    let let_go = std::iter::from_fn(|| {
        client
            .receive(PATIENCE.saturating_sub(start.elapsed()))
            .expect("received")
    })
    .any(|message| {
        message.kind() == Kind::Signal
            && message.argument(0) == Some(Argument::Text(NAME.word()))
            && message.argument(2) == Some(Argument::Text(""))
    });
    assert!(let_go, "the name is still held");
    assert_eq!(
        client.name_owner(NAME.word(), PATIENCE).expect("asked"),
        None
    );
    drop(kept);
}

/// Dispatches `event_loop` on `world`'s session until `done` holds.
fn dispatched_until(
    event_loop: &mut EventLoop<Session<Headless>>,
    world: &mut World,
    mut done: impl FnMut() -> bool,
) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < PATIENCE, "it did not come to pass");
        // The loop waits for its sources' events: what comes to pass is
        // dispatched by one.
        event_loop
            .dispatch(
                Some(PATIENCE.saturating_sub(start.elapsed())),
                &mut world.session,
            )
            .expect("a turn");
    }
}

/// `manager` served in the loop of `handle`: what it is asked is answered
/// at the turn its socket brings, as the person's manager answers beside
/// the compositor's loop. The registration, to take it out again.
fn manager_in_the_loop(
    handle: &LoopHandle<Session<Headless>>,
    manager: &Rc<RefCell<Manager>>,
) -> RegistrationToken {
    let socket = manager
        .borrow()
        .connection
        .as_fd()
        .try_clone_to_owned()
        .expect("a copy");
    let asked = Rc::clone(manager);
    handle
        .insert_source(
            Generic::<_, std::convert::Infallible>::new(socket),
            move |_, _: &mut Session<Headless>| {
                asked.borrow_mut().serve();
                Ok(PostAction::Continue)
            },
        )
        .expect("the manager in the loop")
}

#[test]
fn started_on_their_own_thread_the_interfaces_leave_nothing_in_the_loop_once_done() {
    // Served, then the bus gone: the channel that brought them and both
    // their sources are gone, and the closure that says their lines with
    // them.
    let mut bus = Bus::start("compositor-interfaces");
    let system = SystemManager::played("compositor-system");
    let mut world = World::new(60_000);
    let mut event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    let lines = Rc::new(RefCell::new(Vec::new()));
    let heard = Rc::clone(&lines);
    interfaces::start(
        &event_loop.handle(),
        (bus.address().to_owned(), system.address().to_owned()),
        Callers::new(own_uid(), Roots::machine(), ALLOWED),
        None,
        move |entry: &Entry<'_>| {
            heard.borrow_mut().push(common::entry_named(entry));
        },
    )
    .expect("started");
    dispatched_until(&mut event_loop, &mut world, || !lines.borrow().is_empty());
    assert_eq!(
        lines.borrow().first().cloned(),
        Some((
            Priority::Info,
            COMPOSITOR_INTERFACES_SERVED.id,
            format!("the privileged interfaces are served as {NAME} on the session's bus")
        ))
    );
    bus.stop();
    dispatched_until(&mut event_loop, &mut world, || {
        Rc::strong_count(&lines) == 1
    });
    assert_eq!(lines.borrow().len(), 2, "{:?}", lines.borrow());

    // Not opened: said, and nothing left either.
    let lines = Rc::new(RefCell::new(Vec::new()));
    let heard = Rc::clone(&lines);
    interfaces::start(
        &event_loop.handle(),
        (bus.address().to_owned(), system.address().to_owned()),
        Callers::new(own_uid(), Roots::machine(), ALLOWED),
        None,
        move |entry: &Entry<'_>| {
            heard.borrow_mut().push(common::entry_named(entry));
        },
    )
    .expect("started");
    dispatched_until(&mut event_loop, &mut world, || {
        Rc::strong_count(&lines) == 1
    });
    let said = lines.borrow();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        (said[0].0, said[0].1),
        (Priority::Warning, COMPOSITOR_INTERFACES_NOT_SERVED.id)
    );
    // Why: the bus.
    assert!(said[0].2.contains("the session's bus failed"), "{said:?}");
}

/// A stream of the output `output` asked for, the pointer left out.
fn record_output(output: &str) -> Message {
    call(
        PATH,
        Some(screencast::INTERFACE),
        screencast::RECORD_OUTPUT,
        vec![Value::String(output.to_owned()), Value::Boolean(false)],
    )
}

/// Verifies: REQ-COMPOSITOR-8, R22.35. Technique: partition -- a caller outside the units
/// allowed, and one in them. Oracle: specification (decision 0219: every
/// recording judged as a picture is).
#[test]
fn a_cast_is_judged_as_a_picture_is_and_refused_to_a_caller_outside_the_units_allowed() {
    let mut place = Place::in_unit(&OTHER);
    let answer = place.asked(&record_output("HEADLESS-1"));
    let (name, text) = refusal(&answer);
    assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
    assert!(text.contains("is admitted by none of the rules"), "{text}");
    assert_eq!(place.interfaces.casting(), 0);
    assert_eq!(place.world.session.desktop().casts().count(), 0);
    // Allowed, it is judged and runs: without a PipeWire to stream to, it
    // fails, and says so.
    let mut place = Place::in_unit(&ASKING);
    let answer = place.asked(&record_output("HEADLESS-1"));
    assert_eq!(
        refusal(&answer),
        (
            "org.freedesktop.DBus.Error.Failed".to_owned(),
            "the compositor has no PipeWire to stream to".to_owned()
        )
    );
    let said = place.said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].1, COMPOSITOR_CAST_NOT_STARTED.name, "{said:?}");
    assert!(
        said[0].2.starts_with("started no cast for :1.")
            && said[0]
                .2
                .ends_with(": the compositor has no PipeWire to stream to"),
        "{said:?}"
    );
    assert_eq!(place.world.session.desktop().casts().count(), 0);
}

/// Verifies: REQ-COMPOSITOR-8, R22.35. Technique: error guessing. Oracle: specification --
/// `Stop` ends only a stream of the caller's, and needs no judgment.
#[test]
fn a_stop_of_a_node_the_caller_does_not_stream_is_refused_unjudged() {
    let mut place = Place::in_unit(&OTHER);
    let stop = call(
        PATH,
        Some(screencast::INTERFACE),
        screencast::STOP,
        vec![Value::Uint32(7)],
    );
    let (name, text) = refusal(&place.asked(&stop));
    assert_eq!(name, "org.freedesktop.DBus.Error.InvalidArgs");
    assert!(
        text.starts_with(":1.") && text.ends_with(" streams no node 7"),
        "{text}"
    );
    assert_eq!(place.interfaces.judging(), 0);
}

/// An entry said, as its priority, the name of its message and its text
/// ([`common::entry_named`]).
type NamedEntry = (Priority, &'static str, String);

/// The interfaces of a caller in a unit allowed, streaming to `daemon`,
/// served in a loop of their own beside the manager, with one window shown.
struct Casting {
    world: World,
    manager: Rc<RefCell<Manager>>,
    event_loop: EventLoop<Session<Headless>>,
    /// What the interfaces said.
    lines: Rc<RefCell<Vec<NamedEntry>>>,
    /// The window shown, and its number.
    window: common::world::Window,
    number: u32,
    /// The source that serves the manager in the loop.
    answering: RegistrationToken,
    /// What a caller was sent beside the answers it waited for, in order.
    heard: Vec<Message>,
    bus: Bus,
    _directory: tempfile::TempDir,
}

impl Casting {
    /// The interfaces of a caller in a unit allowed, streaming to `daemon`.
    fn to(daemon: &Daemon) -> Self {
        // Every connection of the test's process is a caller in the unit.
        let Place {
            mut world,
            interfaces,
            client: _,
            manager,
            bus,
            directory,
        } = Place::in_unit(&ASKING);
        let interfaces = interfaces.with_pipewire(daemon.runtime().to_owned());
        let manager = Rc::new(RefCell::new(manager.expect("a manager")));
        let window = world.shown(64, 48, 0xffff_0000);
        let number = world
            .session
            .desktop()
            .windows()
            .iter()
            .find(|held| held.location.is_some())
            .map(|held| held.number.0)
            .expect("the window numbered");
        let event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
        session::watch_read_backs(&event_loop.handle(), &world.session).expect("watched");
        let answering = manager_in_the_loop(&event_loop.handle(), &manager);
        let lines = Rc::new(RefCell::new(Vec::new()));
        let heard = Rc::clone(&lines);
        interfaces::register(
            &event_loop.handle(),
            interfaces,
            move |entry: &Entry<'_>| {
                heard.borrow_mut().push(common::entry_named(entry));
            },
        )
        .expect("registered");
        Self {
            world,
            manager,
            event_loop,
            lines,
            window,
            number,
            answering,
            heard: Vec::new(),
            bus,
            _directory: directory,
        }
    }

    /// Turns of the loop -- the interfaces, the read backs, the manager --
    /// each followed by an exchange of the world's client and the session's
    /// work due, its clock then moved on to its next deadline, until
    /// `done`, an answer's timeout at most, naming `what` and saying what
    /// the interfaces, the session and `daemon` said where it does not come.
    fn turns(&mut self, daemon: &Daemon, what: &str, mut done: impl FnMut(&mut World) -> bool) {
        // The session's clock follows the real one: the daemon and the
        // consumer run on it, and a stream's bounds are counted on it.
        let start = Instant::now();
        let base_us = self.world.now_us();
        let elapsed_us =
            |start: Instant| i64::try_from(start.elapsed().as_micros()).unwrap_or(i64::MAX);
        loop {
            // What the world's client sent first -- the loop does not watch
            // its socket, so a commit made before the turns would else wait
            // for a source of the loop to fire.
            self.world.reach(base_us + elapsed_us(start));
            self.world.pump();
            if done(&mut self.world) {
                break;
            }
            let left = PATIENCE.saturating_sub(start.elapsed());
            assert!(
                !left.is_zero(),
                "{what} did not come to pass; the interfaces said {:?}; the session said {:?}; \
                 each cast's pictures drawn: {:?}; the daemon said: {}",
                self.lines.borrow(),
                self.world.session.take_said(),
                self.world
                    .session
                    .desktop()
                    .casts()
                    .map(|(id, _)| (id, self.world.session.cast_pictures(id)))
                    .collect::<Vec<_>>(),
                daemon.log()
            );
            // Until the session's next deadline, or what a source brings.
            let due = self.world.session.deadline().map_or(left, |deadline_us| {
                let wait_us = deadline_us.saturating_sub(base_us + elapsed_us(start));
                Duration::from_micros(u64::try_from(wait_us).unwrap_or(0)).min(left)
            });
            self.event_loop
                .dispatch(Some(due), &mut self.world.session)
                .expect("a turn");
        }
    }

    /// What `child` writes to its output, gathered as the loop turns: each
    /// chunk read as its pipe is readable, until the pipe ends.
    fn hear(&self, child: &mut Child) -> Rc<RefCell<String>> {
        let output = OwnedFd::from(child.stdout.take().expect("its output piped"));
        let reader = File::from(output.try_clone().expect("a copy"));
        let heard = Rc::new(RefCell::new(String::new()));
        let kept = Rc::clone(&heard);
        self.event_loop
            .handle()
            .insert_source(
                Generic::<_, std::convert::Infallible>::new(output),
                move |_, _: &mut Session<Headless>| {
                    let mut chunk = [0_u8; 4096];
                    match (&reader).read(&mut chunk) {
                        Ok(0) | Err(_) => Ok(PostAction::Remove),
                        Ok(read) => {
                            kept.borrow_mut()
                                .push_str(&String::from_utf8_lossy(&chunk[..read]));
                            Ok(PostAction::Continue)
                        }
                    }
                },
            )
            .expect("heard");
        heard
    }

    /// The answer to `serial` that `client` is sent, naming `what`: the
    /// loop woken while `client` has something to read.
    fn answer(
        &mut self,
        client: &mut Connection,
        serial: NonZeroU32,
        daemon: &Daemon,
        what: &str,
    ) -> Message {
        let socket = client.as_fd().try_clone_to_owned().expect("a copy");
        let heeding = self
            .event_loop
            .handle()
            .insert_source(
                Generic::<_, std::convert::Infallible>::new(socket),
                |_, _: &mut Session<Headless>| Ok(PostAction::Continue),
            )
            .expect("watched");
        let mut answer = None;
        let mut heard = Vec::new();
        self.turns(daemon, what, |_| {
            answer = answer
                .take()
                .or_else(|| answered_keeping(client, serial, &mut heard));
            answer.is_some()
        });
        self.heard.extend(heard);
        self.event_loop.handle().remove(heeding).expect("removed");
        answer.expect("an answer")
    }

    /// The signal of the compositor that `client`'s stream stopped -- the
    /// first among what it was sent beside its answers, or the next it is
    /// sent --: its node and its reason.
    fn stopped(&mut self, client: &mut Connection, daemon: &Daemon) -> (u32, String) {
        if let Some(index) = self
            .heard
            .iter()
            .position(|heard| stopped_of(heard).is_some())
        {
            let heard = self.heard.remove(index);
            return stopped_of(&heard).expect("a stop");
        }
        let socket = client.as_fd().try_clone_to_owned().expect("a copy");
        let heeding = self
            .event_loop
            .handle()
            .insert_source(
                Generic::<_, std::convert::Infallible>::new(socket),
                |_, _: &mut Session<Headless>| Ok(PostAction::Continue),
            )
            .expect("watched");
        let mut stopped = None;
        self.turns(daemon, "the stream's stop told", |_| {
            while stopped.is_none()
                && let Some(message) = client.receive(Duration::ZERO).expect("received")
            {
                stopped = stopped_of(&message);
            }
            stopped.is_some()
        });
        self.event_loop.handle().remove(heeding).expect("removed");
        stopped.expect("a stop")
    }

    /// A monitor of the bus, watching each `AddMatch` and `RemoveMatch`
    /// asked of it.
    fn monitor(&self) -> Connection {
        let mut monitor = self.caller();
        let rules = Array::new(
            Type::String,
            vec![
                "type='method_call',member='AddMatch'".into(),
                "type='method_call',member='RemoveMatch'".into(),
            ],
        )
        .expect("rules");
        let become_monitor = Message::method_call(BUS_PATH, "BecomeMonitor")
            .and_then(|call| call.with_interface(MONITORING))
            .and_then(|call| call.with_destination(BUS.word()))
            .and_then(|call| call.with_body(vec![rules.into(), 0_u32.into()]))
            .expect("a call");
        monitor
            .call(&become_monitor, PATIENCE)
            .expect("a monitor of the bus");
        monitor
    }

    /// The calls of the rules `monitor` watched -- each its member and its
    /// rule -- that name `caller`, until `done` holds of them.
    fn matches_until(
        &mut self,
        monitor: &mut Connection,
        (caller, daemon): (&str, &Daemon),
        done: impl Fn(&[(String, String)]) -> bool,
    ) -> Vec<(String, String)> {
        let socket = monitor.as_fd().try_clone_to_owned().expect("a copy");
        let heeding = self
            .event_loop
            .handle()
            .insert_source(
                Generic::<_, std::convert::Infallible>::new(socket),
                |_, _: &mut Session<Headless>| Ok(PostAction::Continue),
            )
            .expect("watched");
        let mut asked = Vec::new();
        let named = format!("arg0='{caller}'");
        self.turns(daemon, "the rules asked of the bus", |_| {
            while let Some(message) = monitor.receive(Duration::ZERO).expect("received") {
                let member = message.member().map(ToString::to_string);
                if let (Some(member), Ok([Value::String(rule)])) = (member, message.body())
                    && rule.contains(&named)
                {
                    asked.push((member, rule.clone()));
                }
            }
            done(&asked)
        });
        self.event_loop.handle().remove(heeding).expect("removed");
        asked
    }

    /// A caller of its own on the bus, in the unit allowed.
    fn caller(&self) -> Connection {
        Connection::open(self.bus.address(), PATIENCE).expect("a caller")
    }

    /// The call that records the window.
    fn record(&self) -> Message {
        call(
            PATH,
            Some(screencast::INTERFACE),
            screencast::RECORD_WINDOW,
            vec![Value::Uint32(self.number), Value::Boolean(false)],
        )
    }

    /// The window recorded by `client`: the node its stream is.
    fn recorded_by(&mut self, client: &mut Connection, daemon: &Daemon) -> u32 {
        self.recorded(client, &self.record(), daemon)
    }

    /// What `call` records, recorded by `client`: the node its stream is.
    fn recorded(&mut self, client: &mut Connection, call: &Message, daemon: &Daemon) -> u32 {
        let serial = client.send(call, PATIENCE).expect("sent");
        let answer = self.answer(client, serial, daemon, "the node's answer");
        match answer.body() {
            Ok([Value::Uint32(node)]) => *node,
            other => panic!(
                "not a node: {other:?} {:?}; the daemon said: {}",
                answer.error_text(),
                daemon.log()
            ),
        }
    }
}

/// Verifies: REQ-COMPOSITOR-8, REQ-COMPOSITOR-9. Technique: scenario, end to end. Oracle:
/// specification (roadmap M22.81: a PipeWire of the test's own consuming
/// the stream) -- a window cast asked over the bus is a node of the
/// daemon, which a consumer linked to it -- another client of the daemon,
/// the testkit's viewer, the format, buffers and cycle negotiated between
/// them by the daemon -- is handed the window's pictures by, its new one as
/// it draws, until the caller stops it, and none drawn before a consumer
/// is linked (decision 0219, amended 2026-12-27: a cast draws only while
/// its node streams); the caller alone is told it stopped. The node is
/// known as a screen's pictures by what a manager of the graph reads of it
/// (decision 0219: what block 08-pipewireaccess restricts a cast by): a
/// video source of the role `Screen`, named as a cast.
#[test]
fn a_window_cast_streams_its_pictures_through_pipewire_to_a_linked_consumer_until_stopped() {
    let daemon = Daemon::started(Clients::Unrestricted);
    let mut casting = Casting::to(&daemon);
    let mut client = casting.caller();
    let node = casting.recorded_by(&mut client, &daemon);
    // Linked to nobody yet: none of its pictures is drawn.
    let (cast, _) = casting
        .world
        .session
        .desktop()
        .casts()
        .next()
        .expect("the cast runs");
    assert_eq!(casting.world.session.cast_pictures(cast), Some(0));
    let manager = daemon.client(MANAGER, "atomos-test-manager");
    let global = manager
        .registry()
        .of(Interface::Node)
        .find(|global| global.id == node)
        .unwrap_or_else(|| {
            panic!(
                "node {node} among {:?}",
                manager.registry().iter().collect::<Vec<_>>()
            )
        });
    for (key, value) in [
        ("node.name", "atomos-cast-0"),
        ("media.class", "Video/Source"),
        ("media.role", "Screen"),
    ] {
        assert_eq!(global.properties.get(key), Some(&text(value)), "{key}");
    }
    // A consumer of its own, linked to the node as a session manager links
    // the portal's, served by the loop.
    let viewer = casting.view(&daemon, "atomos-test-consumer", 64, 48);
    casting.linked(&daemon, "atomos-cast-0", "atomos-test-consumer");
    let first = |frame: &Vec<u8>| frame.first_chunk::<4>().copied();
    casting.turns(&daemon, "the window's picture handed on", |_| {
        !viewer.borrow().received().is_empty()
    });
    let handed = first(&viewer.borrow().received()[0]);
    assert!(
        handed.is_some_and(|pixel| near(pixel, [0xff, 0, 0, 0xff])),
        "{handed:?}"
    );
    // The window draws anew: the consumer is handed its new picture.
    let buffer = casting.world.buffer(64, 48, 0xff00_ff00);
    casting.window.surface.attach(Some(&buffer), 0, 0);
    casting.window.surface.damage_buffer(0, 0, 64, 48);
    casting.window.surface.commit();
    casting.turns(&daemon, "the new picture handed on", |_| {
        viewer
            .borrow()
            .received()
            .last()
            .and_then(first)
            .is_some_and(|pixel| near(pixel, [0, 0xff, 0, 0xff]))
    });
    // Stopped by its caller: told so, answered, said, and gone from the
    // desktop. Another connection that asks for every signal of the
    // interface hears none.
    let mut bystander = casting.caller();
    let signals = MatchRule::new()
        .kind(Kind::Signal)
        .interface(screencast::INTERFACE.word())
        .expect("a rule");
    bystander.add_match(&signals, PATIENCE).expect("watched");
    let stop = call(
        PATH,
        Some(screencast::INTERFACE),
        screencast::STOP,
        vec![Value::Uint32(node)],
    );
    let serial = client.send(&stop, PATIENCE).expect("sent");
    let answer = casting.answer(&mut client, serial, &daemon, "the stop's answer");
    assert_eq!(answer.kind(), Kind::MethodReturn);
    // Told before its answer.
    assert_eq!(
        casting
            .heard
            .iter()
            .filter_map(stopped_of)
            .collect::<Vec<_>>(),
        [(node, "stopped".to_owned())]
    );
    let overheard = sent_before_now(&mut bystander);
    assert!(
        overheard.iter().all(|heard| stopped_of(heard).is_none()),
        "{overheard:?}"
    );
    assert_eq!(casting.world.session.desktop().casts().count(), 0);
    let said = casting.lines.borrow();
    assert!(
        said.iter()
            .any(|(priority, message, line)| *priority == Priority::Info
                && *message == COMPOSITOR_CAST_STARTED.name
                && line.starts_with(&format!("started cast 0 as node {node} for :1."))),
        "{said:?}"
    );
    assert!(
        said.iter()
            .any(|(_, message, line)| *message == COMPOSITOR_CAST_ENDED.name
                && line.starts_with("cast 0 of :1.")
                && line.ends_with(" stopped it")),
        "{said:?}"
    );
}

/// Verifies: REQ-COMPOSITOR-8, REQ-COMPOSITOR-9. Technique: error guessing
/// -- a consumer that keeps every buffer it is handed and gives none back,
/// as a consumer slower than the frames does. Oracle: specification
/// (decision 0219: nothing of a cast waits for its taker) -- the session
/// goes on presenting the window's frames and drawing the cast's pictures,
/// and the consumer is handed each buffer once, no more than it holds.
#[test]
fn a_consumer_that_holds_every_buffer_holds_neither_the_session_nor_the_cast_s_pictures() {
    let daemon = Daemon::started(Clients::Unrestricted);
    let mut casting = Casting::to(&daemon);
    let mut client = casting.caller();
    let _node = casting.recorded_by(&mut client, &daemon);
    let viewer = casting.view(&daemon, "atomos-test-consumer", 64, 48);
    viewer.borrow_mut().hold();
    casting.linked(&daemon, "atomos-cast-0", "atomos-test-consumer");
    casting.turns(&daemon, "the window's picture handed on", |_| {
        !viewer.borrow().received().is_empty()
    });
    let (cast, _) = casting
        .world
        .session
        .desktop()
        .casts()
        .next()
        .expect("the cast runs");
    // The window draws anew, a frame at a time, and no buffer comes back:
    // each frame is presented, and a picture of the cast drawn for it.
    // More rounds than the most buffers a stream asks for (16, as Mutter).
    let rounds = 20;
    for (round, pixel) in [0xff00_ff00_u32, 0xff00_00ff]
        .into_iter()
        .cycle()
        .take(rounds)
        .enumerate()
    {
        let drawn = casting.world.session.cast_pictures(cast).expect("it runs");
        let frames = casting.world.told.done.len();
        let buffer = casting.world.buffer(64, 48, pixel);
        casting.window.surface.attach(Some(&buffer), 0, 0);
        casting.window.surface.damage_buffer(0, 0, 64, 48);
        let _frame = casting.window.surface.frame(&casting.world.handle(), ());
        casting.window.surface.commit();
        casting.turns(
            &daemon,
            &format!("frame {round} presented and the cast's picture of it drawn"),
            |world| {
                world.told.done.len() > frames
                    && world
                        .session
                        .cast_pictures(cast)
                        .is_some_and(|now| now > drawn)
            },
        );
    }
    let held = viewer.borrow();
    let buffers: std::collections::BTreeSet<u32> = held.taken().iter().copied().collect();
    assert_eq!(
        held.received().len(),
        buffers.len(),
        "a buffer it holds handed again: {:?}",
        held.taken()
    );
    let drawn = casting.world.session.cast_pictures(cast).expect("it runs");
    // Past every buffer it holds: the pictures went on once none was free.
    let held_buffers = u64::try_from(buffers.len()).expect("a count");
    assert!(
        drawn > u64::try_from(rounds).expect("a count") && drawn > held_buffers,
        "{drawn} pictures drawn, {held_buffers} buffers held"
    );
}

/// Verifies: REQ-COMPOSITOR-8. Technique: state-transition -- a caller that
/// leaves the bus after its node was answered, and one that left before
/// its leaving was watched. Oracle: specification (decision 0219, amended
/// 2026-12-27: a stream ends once its caller leaves the bus).
#[test]
fn a_cast_ends_once_its_caller_leaves_the_bus_also_where_it_left_before_it_was_watched() {
    let daemon = Daemon::started(Clients::Unrestricted);
    let mut casting = Casting::to(&daemon);
    let mut caller = casting.caller();
    let node = casting.recorded_by(&mut caller, &daemon);
    let name = caller.unique_name().to_string();
    drop(caller);
    let left = format!("cast 0 of {name} ended: {name} left the bus");
    let lines = Rc::clone(&casting.lines);
    casting.turns(&daemon, "the cast's end", |_| {
        lines.borrow().iter().any(|(_, _, line)| *line == left)
    });
    assert_eq!(
        casting.world.session.desktop().casts().count(),
        0,
        "node {node}"
    );

    // A caller judged while it leaves: gone once the bus said who it is,
    // before the compositor read the manager's word and asked the bus to
    // say when it leaves.
    {
        let mut manager = casting.manager.borrow_mut();
        manager.answering = false;
        manager.asked.clear();
    }
    let mut caller = casting.caller();
    let name = caller.unique_name().to_string();
    let _serial = caller.send(&casting.record(), PATIENCE).expect("sent");
    let manager = Rc::clone(&casting.manager);
    casting.turns(&daemon, "the manager's question", |_| {
        !manager.borrow().asked.is_empty()
    });
    // Gone, as the bus says it, before the manager answers.
    let mut watching = casting.caller();
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .sender("org.freedesktop.DBus")
        .and_then(|rule| rule.member("NameOwnerChanged"))
        .and_then(|rule| rule.argument(0, &name))
        .expect("a rule");
    watching.add_match(&rule, PATIENCE).expect("watched");
    drop(caller);
    let start = Instant::now();
    let gone = std::iter::from_fn(|| {
        watching
            .receive(PATIENCE.saturating_sub(start.elapsed()))
            .expect("received")
    })
    .any(|message| {
        message.kind() == Kind::Signal
            && message.argument(0) == Some(Argument::Text(&name))
            && message.argument(2) == Some(Argument::Text(""))
    });
    assert!(gone, "{name} did not leave the bus");
    {
        // Its question answered, and the next as they come.
        let mut manager = manager.borrow_mut();
        let question = manager.asked.pop().expect("a question");
        let answer = manager.told(&question);
        let _serial = manager
            .connection
            .send(&answer, PATIENCE)
            .expect("answered");
        manager.answering = true;
    }
    let left = format!("cast 1 of {name} ended: {name} left the bus");
    casting.turns(&daemon, "the cast's end", |_| {
        lines.borrow().iter().any(|(_, _, line)| *line == left)
    });
    assert_eq!(casting.world.session.desktop().casts().count(), 0);
}

/// Verifies: REQ-COMPOSITOR-8. Technique: state-transition -- a window
/// cast whose window goes, and an output's cast that runs as the
/// interfaces stop. Oracle: specification (decision 0219: a stream ends
/// with what it shows, and with the interfaces that started it) -- each
/// ends, said, the window's caller told it stopped as what it showed is
/// gone, and the desktop casts nothing more.
#[test]
fn a_cast_ends_once_what_it_shows_goes_and_every_cast_once_the_interfaces_stop() {
    let daemon = Daemon::started(Clients::Unrestricted);
    let mut casting = Casting::to(&daemon);
    let mut client = casting.caller();
    let name = client.unique_name().to_string();
    let window = casting.recorded_by(&mut client, &daemon);
    let _output = casting.recorded(&mut client, &record_output("HEADLESS-1"), &daemon);
    assert_eq!(casting.world.session.desktop().casts().count(), 2);
    casting.window.surface.attach(None, 0, 0);
    casting.window.surface.commit();
    let gone = format!("cast 0 of {name} ended: what it showed is gone");
    let lines = Rc::clone(&casting.lines);
    casting.turns(&daemon, "the window cast's end", |_| {
        lines.borrow().iter().any(|(_, _, line)| *line == gone)
    });
    assert_eq!(casting.world.session.desktop().casts().count(), 1);
    assert_eq!(
        casting.stopped(&mut client, &daemon),
        (window, "gone".to_owned())
    );
    // The bus stops; the manager, which ends with it, is no longer served.
    casting
        .event_loop
        .handle()
        .remove(casting.answering)
        .expect("removed");
    casting.bus.stop();
    let stopped = format!("cast 1 of {name} ended: the privileged interfaces stop");
    casting.turns(&daemon, "the output cast's end", |_| {
        lines.borrow().iter().any(|(_, _, line)| *line == stopped)
    });
    assert_eq!(casting.world.session.desktop().casts().count(), 0);
}

/// Verifies: REQ-COMPOSITOR-8, REQ-COMPOSITOR-9. Technique: error guessing
/// -- the person's PipeWire ends while a cast streams to it, and a cast is
/// asked of it once it ended. Oracle: specification (decision 0219: a
/// stream that fails ends alone, said) -- the cast ends with its stream,
/// its caller told it failed, and the next is refused as failed, saying
/// why.
#[test]
fn a_cast_ends_once_its_pipewire_goes_and_one_asked_of_it_then_is_refused_as_failed() {
    let mut daemon = Daemon::started(Clients::Unrestricted);
    let mut casting = Casting::to(&daemon);
    let mut client = casting.caller();
    let name = client.unique_name().to_string();
    let node = casting.recorded(&mut client, &record_output("HEADLESS-1"), &daemon);
    daemon.stop();
    let ended = format!("cast 0 of {name} ended: ");
    let lines = Rc::clone(&casting.lines);
    casting.turns(&daemon, "the cast's end", |_| {
        lines
            .borrow()
            .iter()
            .any(|(_, _, line)| line.starts_with(&ended))
    });
    assert_eq!(casting.world.session.desktop().casts().count(), 0);
    assert_eq!(
        casting.stopped(&mut client, &daemon),
        (node, "failed".to_owned())
    );
    let serial = client
        .send(&record_output("HEADLESS-1"), PATIENCE)
        .expect("sent");
    let answer = casting.answer(&mut client, serial, &daemon, "the refusal");
    let (error, text) = refusal(&answer);
    assert_eq!(error, "org.freedesktop.DBus.Error.Failed");
    assert!(
        text.starts_with("PipeWire could not be connected to"),
        "{text}"
    );
    assert_eq!(casting.world.session.desktop().casts().count(), 0);
}

/// Verifies: REQ-COMPOSITOR-8, REQ-COMPOSITOR-7. Technique:
/// state-transition -- an output's cast whose node was answered, as the
/// session locks. Oracle: specification (decision 0219, amended
/// 2026-12-27: a running cast ends as the session locks, the security
/// list's L13, and its caller alone is told by `Stopped` why) -- its
/// caller is told the node and `locked`, the end is said, and the desktop
/// casts nothing more.
#[test]
fn a_cast_ends_as_the_session_locks_and_its_caller_is_told_so() {
    let daemon = Daemon::started(Clients::Unrestricted);
    let mut casting = Casting::to(&daemon);
    let mut client = casting.caller();
    let name = client.unique_name().to_string();
    let node = casting.recorded(&mut client, &record_output("HEADLESS-1"), &daemon);
    let mut locker = casting.world.shell(ShellRole::Lock);
    casting.world.as_guest(&mut locker, |world| {
        let _lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
    });
    assert_eq!(
        casting.stopped(&mut client, &daemon),
        (node, "locked".to_owned())
    );
    let ended = format!("cast 0 of {name} ended: the session locked");
    let said = casting.lines.borrow();
    assert!(said.iter().any(|(_, _, line)| *line == ended), "{said:?}");
    assert_eq!(casting.world.session.desktop().casts().count(), 0);
}

/// Verifies: REQ-COMPOSITOR-8. Technique: state-transition -- a caller's
/// stream stopped by it, then a stream of it whose caller leaves the bus.
/// Oracle: specification (decision 0219, amended 2026-12-27: the rule that
/// watches a caller's leaving is taken off the bus once its last stream
/// ended) -- the compositor adds the rule as each stream starts, and takes
/// the same rule off as each ends, also where its caller left.
#[test]
fn the_rule_that_watches_a_caller_is_taken_off_the_bus_once_its_last_cast_ended() {
    let daemon = Daemon::started(Clients::Unrestricted);
    let mut casting = Casting::to(&daemon);
    let mut monitor = casting.monitor();
    let mut client = casting.caller();
    let name = client.unique_name().to_string();
    let node = casting.recorded_by(&mut client, &daemon);
    let stop = call(
        PATH,
        Some(screencast::INTERFACE),
        screencast::STOP,
        vec![Value::Uint32(node)],
    );
    let serial = client.send(&stop, PATIENCE).expect("sent");
    let answer = casting.answer(&mut client, serial, &daemon, "the stop's answer");
    assert_eq!(answer.kind(), Kind::MethodReturn);
    let stopped = casting.matches_until(&mut monitor, (&name, &daemon), |asked| asked.len() >= 2);
    let rule = stopped
        .first()
        .map(|(_, rule)| rule.clone())
        .expect("a rule");
    let watched_and_unwatched = [
        ("AddMatch".to_owned(), rule.clone()),
        ("RemoveMatch".to_owned(), rule),
    ];
    assert_eq!(stopped, watched_and_unwatched);
    // Recorded anew, then gone from the bus.
    let _node = casting.recorded_by(&mut client, &daemon);
    drop(client);
    let left = casting.matches_until(&mut monitor, (&name, &daemon), |asked| asked.len() >= 2);
    assert_eq!(left, watched_and_unwatched);
    assert_eq!(casting.world.session.desktop().casts().count(), 0);
}

/// Verifies: REQ-COMPOSITOR-8. Technique: boundary -- a stream whose node
/// is still not in the graph past the bound. Oracle: specification
/// ([`JUDGED_WITHIN`]: a call is answered within it) -- refused as failed,
/// saying how long its node was waited for, and the cast ends.
#[test]
fn a_cast_whose_node_is_not_in_the_graph_in_time_is_refused_as_failed() {
    let directory = atomos_testkit::shallow::directory("compositor-silent")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The person's socket, whose daemon never answers: listened on, never
    // accepted.
    let _silent = UnixListener::bind(directory.path().join(CLIENTS)).expect("a socket listened on");
    let mut place = Place::in_unit(&ASKING).with_pipewire(directory.path());
    let asked_us = place.world.now_us();
    let serial = place
        .client
        .send(&record_output("HEADLESS-1"), PATIENCE)
        .expect("sent");
    place.cast_started(asked_us);
    let answer = place.answer_at(serial, asked_us + judged_within_us() + 1);
    let micros = JUDGED_WITHIN.as_micros();
    assert_eq!(
        refusal(&answer),
        (
            "org.freedesktop.DBus.Error.Failed".to_owned(),
            format!(
                "its node was not in the graph {}.{:03} ms after it was asked for",
                micros / 1000,
                micros % 1000
            )
        )
    );
    assert_eq!(place.interfaces.casting(), 0);
    assert_eq!(place.world.session.desktop().casts().count(), 0);
}

/// Verifies: REQ-COMPOSITOR-8. Technique: error guessing -- a window by a
/// number no window has, and an area off the screen. Oracle: specification
/// (decision 0219: what names nothing on the screen is invalid) -- each is
/// refused as invalid, and no cast runs.
#[test]
fn a_cast_of_no_window_or_of_an_area_off_the_screen_is_refused_as_invalid() {
    let directory = atomos_testkit::shallow::directory("compositor-unasked")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut place = Place::in_unit(&ASKING).with_pipewire(directory.path());
    let window = call(
        PATH,
        Some(screencast::INTERFACE),
        screencast::RECORD_WINDOW,
        vec![Value::Uint32(99), Value::Boolean(false)],
    );
    assert_eq!(
        refusal(&place.asked(&window)),
        (
            "org.freedesktop.DBus.Error.InvalidArgs".to_owned(),
            "no window is numbered 99".to_owned()
        )
    );
    let area = call(
        PATH,
        Some(screencast::INTERFACE),
        screencast::RECORD_AREA,
        vec![
            Value::Int32(-20),
            Value::Int32(-20),
            Value::Uint32(10),
            Value::Uint32(10),
            Value::Boolean(false),
        ],
    );
    let (error, _) = refusal(&place.asked(&area));
    assert_eq!(error, "org.freedesktop.DBus.Error.InvalidArgs");
    assert_eq!(place.interfaces.casting(), 0);
    assert_eq!(place.world.session.desktop().casts().count(), 0);
}

/// Verifies: REQ-COMPOSITOR-8. Technique: error guessing -- a method the
/// interface does not have, and one of its methods with arguments of
/// another signature. Oracle: specification (the D-Bus specification's
/// standard errors) -- each refused unjudged, by its standard error.
#[test]
fn a_cast_method_the_interface_lacks_or_asked_amiss_is_answered_by_the_standard_errors() {
    let mut place = Place::in_unit(&ASKING);
    let lacking = call(
        PATH,
        Some(screencast::INTERFACE),
        "RecordEverything",
        Vec::new(),
    );
    let (error, _) = refusal(&place.asked(&lacking));
    assert_eq!(error, "org.freedesktop.DBus.Error.UnknownMethod");
    let amiss = call(
        PATH,
        Some(screencast::INTERFACE),
        screencast::RECORD_OUTPUT,
        vec![Value::Uint32(1)],
    );
    let (error, _) = refusal(&place.asked(&amiss));
    assert_eq!(error, "org.freedesktop.DBus.Error.InvalidArgs");
    assert_eq!(place.interfaces.judging(), 0);
}
