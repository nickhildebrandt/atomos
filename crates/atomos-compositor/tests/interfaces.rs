// SPDX-License-Identifier: GPL-3.0-or-later

//! The privileged interfaces on a bus of the test's own (Debian's
//! `dbus-daemon`, which hands over a sender's pidfd), answering a client of
//! the test: a picture of the headless screen taken for a caller in a unit
//! allowed and its flash shown, every refusal -- a caller outside the
//! units, a unit transient or read from outside `/usr`, no manager, a
//! judgment late, an area off the screen, a capture too soon, a sender with
//! a call already judged, the bound of judgments -- and the standard
//! answers of a D-Bus object. The caller is the test's own process, which
//! the files under the test's roots place in a unit, or out of it; the
//! person's service manager is a connection of the test's own, which holds
//! its name and says what the unit is.

mod common;

use std::cell::{Cell, RefCell};
use std::num::NonZeroU32;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_compositor::capture;
use atomos_compositor::headless::Headless;
use atomos_compositor::interfaces::callers::{Callers, MANAGER, unit_path};
use atomos_compositor::interfaces::screenshot::{AREA, INTERFACE, SCREEN};
use atomos_compositor::interfaces::{
    self, INTROSPECTION, Interfaces, JUDGED_WITHIN_US, JUDGING, NAME, PATH,
};
use atomos_compositor::session::Session;
use atomos_compositor::time::now_us;
use atomos_dbus::connection::Connection;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Argument, Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_event_loop::{EventLoop, Generic, PostAction, RegistrationToken};
use atomos_journal::Priority;
use atomos_peer::{Roots, UserUnit, group_of};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_testkit::peers::{own_uid, written};
use atomos_testkit::timeout::Timeout;

use common::logind::Bus;
use common::world::{HEIGHT, WIDTH, World, background, near};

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

/// The person's service manager of the test's own: it holds
/// [`MANAGER`] and, while it answers, says every unit is `unit`.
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
        let taken = connection
            .request_name(MANAGER, 4, PATIENCE)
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
    directory: tempfile::TempDir,
}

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
        let bus = Bus::start("compositor-interfaces");
        let interfaces = Interfaces::open(bus.address(), Callers::new(uid, roots, ALLOWED))
            .unwrap_or_else(|error| panic!("served: {}", atomos_error::said(&error)));
        let client = Connection::open(bus.address(), PATIENCE).expect("a client");
        let manager = said.map(|unit| Manager::start(&bus, unit));
        Self {
            world: World::new(60_000),
            interfaces,
            client,
            manager,
            bus,
            directory,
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
            readable(&[self.interfaces.as_fd(), manager.as_fd()], left);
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

    /// Serves until the client has the answer to its call of `serial`.
    fn answer(&mut self, serial: NonZeroU32) -> Message {
        self.answer_when(serial, None)
    }

    /// [`Place::answer`], the session's clock read as `at_us`.
    fn answer_at(&mut self, serial: NonZeroU32, at_us: i64) -> Message {
        self.answer_when(serial, Some(at_us))
    }

    /// [`Place::answer`], the session's clock read as `at_us` where it is
    /// given, and as the clock said when the call was asked for otherwise:
    /// one moment for the whole judgment, which a loaded machine's turns
    /// never stretch past its bound.
    fn answer_when(&mut self, serial: NonZeroU32, at_us: Option<i64>) -> Message {
        let start = Instant::now();
        let now_us = at_us.unwrap_or_else(|| now_us().expect("the clock"));
        loop {
            self.interfaces
                .serve(&mut self.world.session, now_us)
                .unwrap_or_else(|error| panic!("served: {}", atomos_error::said(&error)));
            if let Some(manager) = &mut self.manager {
                manager.serve();
            }
            if let Some(answer) = answered(&mut self.client, serial) {
                return answer;
            }
            assert!(start.elapsed() < PATIENCE, "no answer came");
            let left = PATIENCE.saturating_sub(start.elapsed());
            let mut sockets = vec![self.interfaces.as_fd(), self.client.as_fd()];
            if let Some(manager) = &self.manager {
                sockets.push(manager.connection.as_fd());
            }
            readable(&sockets, left);
        }
    }

    /// The lines said, as their priority and text.
    fn said(&mut self) -> Vec<(Priority, String)> {
        self.interfaces.take_said()
    }
}

/// The answer to `client`'s call of `serial`, where it came; what else
/// came is passed over.
fn answered(client: &mut Connection, serial: NonZeroU32) -> Option<Message> {
    while let Some(message) = client.receive(Duration::ZERO).expect("received") {
        if message.reply_serial() == Some(serial) {
            return Some(message);
        }
    }
    None
}

/// Waits until one of `sockets` is readable -- the bus brought one of them
/// something -- or `left` passed: the wait of a turn of the test's own,
/// as the compositor's loop waits on its bus. Each socket's connection
/// reads everything it holds at its turn, so that none waits unread.
fn readable(sockets: &[BorrowedFd<'_>], left: Duration) {
    let mut polled: Vec<PollFd<'_>> = sockets
        .iter()
        .map(|socket| PollFd::new(socket, PollFlags::IN))
        .collect();
    match atomos_syscall::event::poll(&mut polled, Some(&Timespec::from(left))) {
        // A signal ends the wait early: the turn after it waits again.
        Ok(_) => {}
        Err(error) if error == Errno::INTR => {}
        Err(error) => panic!("polled: {}", atomos_error::said(&error)),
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

/// That the bus passes on a reply nobody asked for -- which a session bus's
/// policy lets through -- so that a test of a forged answer passed over
/// tests the compositor, not the bus.
fn a_reply_nobody_asked_for_arrives(place: &Place) {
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
    passed_on(&mut forger);
    let start = Instant::now();
    let arrived = std::iter::from_fn(|| {
        receiver
            .receive(PATIENCE.saturating_sub(start.elapsed()))
            .expect("received")
    })
    .any(|message| message.reply_serial() == Some(NonZeroU32::MIN));
    assert!(arrived, "the bus passed on no reply nobody asked for");
}

/// A call of `member` of `interface` at `path`, with `body`.
fn call(path: &str, interface: Option<&str>, member: &str, body: Vec<Value>) -> Message {
    let call = Message::method_call(path, member)
        .and_then(|call| call.with_destination(NAME))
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

/// The pixel at `x`, `y` of a picture `width` pixels wide.
fn pixel(pixels: &[u8], width: u32, x: u32, y: u32) -> [u8; 4] {
    let at = usize::try_from((y * width + x) * 4).expect("an index");
    pixels[at..at + 4].try_into().expect("four bytes")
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
    let said = place.said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Info);
    assert!(
        said[0]
            .1
            .starts_with(&format!("took a picture of {WIDTH}x{HEIGHT} for :1.")),
        "{said:?}"
    );

    // Without the pointer: the same wherever the pointer is not.
    flash_waited_out(&mut place.world);
    let cursor = place
        .world
        .session
        .desktop()
        .cursor()
        .map(|(_, place)| place);
    let (_, _, cursorless) = picture(place.asked(&screen(false)));
    let mut differs = false;
    for y in 0..HEIGHT {
        for x in 0..WIDTH {
            let under = cursor.is_some_and(|place| {
                let (x, y) = (i32::try_from(x).expect("x"), i32::try_from(y).expect("y"));
                x >= place.location.x
                    && y >= place.location.y
                    && x < place.location.x + place.size.width
                    && y < place.location.y + place.size.height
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
    // Each frame after draws it fainter, until one draws it no more.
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
        "process {} of user {} is in none of the units that may ask",
        std::process::id(),
        own_uid()
    );
    assert!(
        text.ends_with(&format!("may not call: {process}")),
        "{text}"
    );
    let said = place.said();
    assert_eq!(
        said,
        vec![(Priority::Notice, format!("refused a call: {text}"))]
    );
    assert_eq!(place.interfaces.judging(), 0);
}

#[test]
fn an_area_off_the_screen_and_a_capture_too_soon_are_refused() {
    let mut place = Place::in_unit(&ASKING);
    let (name, text) = refusal(&place.asked(&area(WIDTH.cast_signed() - 5, 0, 10, 10)));
    assert_eq!(name, "org.freedesktop.DBus.Error.InvalidArgs");
    assert_eq!(
        text,
        format!("the area of 10x10 at (315, 0) is not wholly on the output of {WIDTH}x{HEIGHT}")
    );
    // Both on one clock: the second at the moment of the first.
    let at_us = now_us().expect("the clock");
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
    assert_eq!(said.len(), 3, "{said:?}");
    assert!(said[0].1.starts_with("took no picture for :1."), "{said:?}");
    assert_eq!(said[1].0, Priority::Info);
    assert_eq!(said[2].0, Priority::Notice);
}

#[test]
fn a_capture_that_fails_is_answered_as_failed() {
    let mut place = Place::in_unit(&ASKING);
    let serial = place.client.send(&screen(false), PATIENCE).expect("sent");
    // Read and judged, not yet run: the compositor's screen is away.
    let start = Instant::now();
    let served = loop {
        let mut served = place
            .interfaces
            .read(now_us().expect("the clock"))
            .expect("read");
        place.manager().serve();
        if let Some(served) = served.pop() {
            break served;
        }
        assert!(start.elapsed() < PATIENCE, "the call was not judged");
        let left = PATIENCE.saturating_sub(start.elapsed());
        let manager = &place.manager.as_ref().expect("a manager").connection;
        readable(&[place.interfaces.as_fd(), manager.as_fd()], left);
    };
    assert_eq!(served.call.serial(), Some(serial));
    place
        .interfaces
        .answer(&served.call, Err(capture::Error::Away))
        .expect("answered");
    let answer = place.answer(serial);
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
    // Two calls of one sender, both passed on before either is read: the
    // second is refused at once, the first runs once judged.
    let first = place.client.send(&screen(false), PATIENCE).expect("sent");
    let second = place.client.send(&screen(false), PATIENCE).expect("sent");
    passed_on(&mut place.client);
    let served = place
        .interfaces
        .read(now_us().expect("the clock"))
        .expect("read");
    assert_eq!(served.len(), 0, "{served:?}");
    assert_eq!(place.interfaces.judging(), 1);
    let (name, text) = refusal(&place.answer(second));
    assert_eq!(name, "org.freedesktop.DBus.Error.LimitsExceeded");
    let sender = place.client.unique_name().to_string();
    assert_eq!(
        text,
        format!("a call of {sender} waits for its judgment already")
    );
    let _picture = picture(place.answer(first));
    assert_eq!(place.interfaces.judging(), 0);

    // JUDGING senders' calls wait for their judgment; the next is refused.
    let mut clients: Vec<Connection> = (0..=JUDGING).map(|_| place.client()).collect();
    let mut serials = Vec::new();
    for client in &mut clients {
        serials.push(client.send(&screen(false), PATIENCE).expect("sent"));
        passed_on(client);
    }
    let _served = place
        .interfaces
        .read(now_us().expect("the clock"))
        .expect("read");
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

#[test]
fn the_object_and_the_way_to_it_say_what_they_are() {
    let mut place = Place::in_unit(&OTHER);
    let introspect = |path: &str| {
        call(
            path,
            Some("org.freedesktop.DBus.Introspectable"),
            "Introspect",
            Vec::new(),
        )
    };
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
    let ping = place.asked(&call(
        PATH,
        Some("org.freedesktop.DBus.Peer"),
        "Ping",
        Vec::new(),
    ));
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
                Some("org.gnome.Shell.Screenshot"),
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
            call(
                PATH,
                Some("org.freedesktop.DBus.Peer"),
                "GetMachineId",
                Vec::new(),
            ),
            "org.freedesktop.DBus.Error.UnknownMethod",
            "the interface org.freedesktop.DBus.Peer has no method GetMachineId".to_owned(),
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

/// The answer to `client`'s call of `serial`, served by `event_loop` on
/// `world`'s session and by `manager`: the manager's socket and the
/// client's wake the loop too while it waits -- copies of them its sources
/// until the answer came -- so that what the bus brings either is served
/// after the turn it ends.
fn answered_in_the_loop(
    event_loop: &mut EventLoop<Session<Headless>>,
    world: &mut World,
    manager: &mut Manager,
    client: &mut Connection,
    serial: NonZeroU32,
) -> Message {
    let handle = event_loop.handle();
    let woken: Vec<RegistrationToken> = [manager.connection.as_fd(), client.as_fd()]
        .into_iter()
        .map(|socket| {
            let copy = socket.try_clone_to_owned().expect("a copy");
            handle
                .insert_source(Generic::new(copy), |(), _: &mut Session<Headless>| {
                    Ok(PostAction::Continue)
                })
                .expect("a source")
        })
        .collect();
    let start = Instant::now();
    let answer = loop {
        event_loop
            .dispatch(
                Some(PATIENCE.saturating_sub(start.elapsed())),
                &mut world.session,
            )
            .expect("a turn");
        manager.serve();
        if let Some(message) = answered(client, serial) {
            break message;
        }
        assert!(start.elapsed() < PATIENCE, "no answer came");
    };
    for token in woken {
        handle.disable(token).expect("no longer woken");
    }
    answer
}

#[test]
fn the_name_is_held_once_and_a_bus_that_ends_ends_the_interfaces_in_the_loop() {
    let place = Place::in_unit(&ASKING);
    let refused = Interfaces::open(
        place.bus.address(),
        Callers::new(own_uid(), Roots::machine(), ALLOWED),
    )
    .expect_err("the name is held");
    assert_eq!(
        atomos_error::said(&refused),
        "de.ts13.atomos.Compositor is held by another connection (RequestName answered 3)"
    );
    // In the session's loop: a call answered, then the bus gone.
    let Place {
        mut world,
        interfaces,
        mut client,
        manager,
        mut bus,
        directory: _directory,
    } = place;
    let mut manager = manager.expect("a manager");
    let mut event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    let lines = Rc::new(RefCell::new(Vec::new()));
    let heard = Rc::clone(&lines);
    interfaces::register(&event_loop.handle(), interfaces, move |priority, line| {
        heard.borrow_mut().push((priority, line.to_owned()));
    })
    .expect("registered");
    let serial = client.send(&screen(false), PATIENCE).expect("sent");
    let answer = answered_in_the_loop(
        &mut event_loop,
        &mut world,
        &mut manager,
        &mut client,
        serial,
    );
    let _picture = picture(answer);
    assert!(
        lines
            .borrow()
            .iter()
            .any(|(_, line)| line.starts_with("took a picture of ")),
        "{:?}",
        lines.borrow()
    );
    // More than a turn reads: the rest waits read, for the next turn.
    for _ in 0..=interfaces::BATCH {
        let _serial = client
            .send(
                &call(PATH, Some("org.freedesktop.DBus.Peer"), "Ping", Vec::new()),
                PATIENCE,
            )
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
    while !lines
        .borrow()
        .iter()
        .any(|(priority, _)| *priority == Priority::Error)
    {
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
    let ends = lines
        .borrow()
        .iter()
        .filter(|(priority, _)| *priority == Priority::Error)
        .count();
    assert_eq!(ends, 1, "{:?}", lines.borrow());
    let last = lines.borrow().last().cloned();
    // The socket's end read, or an answer written to it: either is the
    // bus's failure.
    assert!(
        last.as_ref()
            .is_some_and(|(priority, line)| *priority == Priority::Error
                && line.starts_with("the privileged interfaces stop: the session's bus failed: ")),
        "{last:?}"
    );
    // Nothing of theirs is left in the loop: the sources removed, the
    // closure that says their lines dropped with them.
    assert_eq!(Rc::strong_count(&lines), 1, "a source of theirs is left");
}

#[test]
fn an_answer_of_another_connection_with_the_question_s_serial_is_passed_over() {
    // The caller is in no unit allowed; a second connection answers every
    // serial the compositor's question may have, as an error: were any of
    // them taken for the bus's, the call would be refused as untold.
    let mut place = Place::in_unit(&OTHER);
    a_reply_nobody_asked_for_arrives(&place);
    let mut forger = place.client();
    let compositor = forger
        .name_owner(NAME, PATIENCE)
        .expect("asked")
        .expect("the compositor holds its name")
        .to_string();
    let serial = place.client.send(&screen(false), PATIENCE).expect("sent");
    passed_on(&mut place.client);
    for forged in 1..=32 {
        let question = Message::method_call("/org/freedesktop/DBus", "GetConnectionCredentials")
            .and_then(|call| call.with_sender(&compositor))
            .expect("a call");
        let question = Message::read(
            &question
                .encode(NonZeroU32::new(forged).expect("not zero"))
                .expect("encoded"),
        )
        .expect("read");
        let lie = Message::error(&question, "org.freedesktop.DBus.Error.Failed", "forged")
            .expect("an error");
        let _sent = forger.send(&lie, PATIENCE).expect("sent");
    }
    passed_on(&mut forger);
    let (name, text) = refusal(&place.answer(serial));
    assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
    assert!(
        text.ends_with(&format!(
            "may not call: process {} of user {} is in none of the units that may ask",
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
    let shadowed = Unit {
        transient: false,
        fragment: "/home/person/.config/systemd/user/atomos-asking.service",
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
            shadowed,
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
            vec![(Priority::Notice, format!("refused a call: {text}"))]
        );
        // The manager was asked by its own name for the unit's object.
        let asked = place.manager().asked.pop().expect("the manager asked");
        assert_eq!(
            asked.path().map(ToString::to_string),
            Some(unit_path("atomos-asking.service"))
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
            "the bus named no manager of {sender}'s unit atomos-asking.service: org.freedesktop.DBus.Error.NameHasNoOwner: "
        )),
        "{text}"
    );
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
    a_reply_nobody_asked_for_arrives(&place);
    let at_us = now_us().expect("the clock");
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

#[test]
fn a_judgment_not_done_in_time_is_refused_at_the_next_turn_whatever_comes_late() {
    let mut place = Place::in_unit(&ASKING);
    place.manager().answering = false;
    let at_us = now_us().expect("the clock");
    let sender = place.client.unique_name().to_string();
    let serial = place.client.send(&screen(false), PATIENCE).expect("sent");
    let question = place.manager_asked(at_us);
    // At the bound it still waits.
    let served = place
        .interfaces
        .read(at_us + JUDGED_WITHIN_US)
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
    let served = place
        .interfaces
        .read(at_us + JUDGED_WITHIN_US + 1)
        .expect("read");
    assert_eq!((served.len(), place.interfaces.judging()), (0, 0));
    let (name, text) = refusal(&place.answer_at(serial, at_us + JUDGED_WITHIN_US + 1));
    assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
    assert_eq!(
        text,
        format!("the judgment of {sender}'s call took longer than 1000000 microseconds")
    );
}

#[test]
fn a_caller_that_left_its_unit_while_the_manager_was_asked_is_refused() {
    // Judged in the unit by its pidfd, then out of it by the time the
    // manager says the unit is installed: the transient unit of the name
    // stopped and the image's started in its place.
    let mut place = Place::in_unit(&ASKING);
    place.manager().answering = false;
    let at_us = now_us().expect("the clock");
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
        text.ends_with(&format!(
            "may not call: process {} of user {} is in none of the units that may ask",
            std::process::id(),
            own_uid()
        )),
        "{text}"
    );
}

/// A place whose interfaces asked the bus about a call of the client and
/// have the bus's answer waiting unread, at `at_us`; `None` where a turn
/// read the bus's answers as fast as they came and asked the manager
/// already, which does not answer.
fn the_bus_s_answer_unread(at_us: i64) -> Option<Place> {
    let mut place = Place::in_unit(&ASKING);
    place.manager().answering = false;
    place.manager().serve();
    let _serial = place.client.send(&screen(false), PATIENCE).expect("sent");
    let waited = atomos_syscall::time::Timespec {
        tv_sec: i64::try_from(PATIENCE.as_secs()).expect("seconds"),
        tv_nsec: 0,
    };
    let start = Instant::now();
    loop {
        let manager = &place.manager.as_ref().expect("a manager").connection;
        let mut polled = [
            atomos_syscall::event::PollFd::new(
                &place.interfaces,
                atomos_syscall::event::PollFlags::IN,
            ),
            atomos_syscall::event::PollFd::new(manager, atomos_syscall::event::PollFlags::IN),
        ];
        let ready = atomos_syscall::event::poll(&mut polled, Some(&waited)).expect("polled");
        assert!(ready > 0, "nothing came");
        let manager_heard = polled[1]
            .revents()
            .contains(atomos_syscall::event::PollFlags::IN);
        let interfaces_heard = polled[0]
            .revents()
            .contains(atomos_syscall::event::PollFlags::IN);
        if manager_heard {
            place.manager().serve();
            if !place.manager().asked.is_empty() {
                return None;
            }
        }
        if interfaces_heard {
            if place.interfaces.judging() == 1 {
                return Some(place);
            }
            assert!(place.interfaces.read(at_us).expect("read").is_empty());
        }
        assert!(start.elapsed() < PATIENCE, "the bus was not asked");
    }
}

#[test]
fn a_bus_gone_while_a_call_is_judged_stops_the_interfaces_at_their_next_question() {
    // The call read, the bus asked about its sender; then the bus's answer
    // waits on the socket, and the bus is gone before it is read. A turn
    // that read the answers as fast as they came is begun again.
    let at_us = now_us().expect("the clock");
    let mut place = (0..3)
        .find_map(|_| the_bus_s_answer_unread(at_us))
        .expect("an answer of the bus unread");
    let _before = place.interfaces.take_said();
    place.bus.stop();
    // The answer is read and the caller judged; the question it leads to
    // cannot be sent -- the bus is gone, its socket's write refused with
    // EPIPE -- and the interfaces stop with nothing left waiting: no
    // refusal, whose answer would fail to send as well.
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
        ..
    } = place;
    // The bus says when the name's owner changes: to none.
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .sender("org.freedesktop.DBus")
        .and_then(|rule| rule.member("NameOwnerChanged"))
        .and_then(|rule| rule.argument(0, NAME))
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
            && message.argument(0) == Some(Argument::Text(NAME))
            && message.argument(2) == Some(Argument::Text(""))
    });
    assert!(let_go, "the name is still held");
    assert_eq!(client.name_owner(NAME, PATIENCE).expect("asked"), None);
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

#[test]
fn started_on_their_own_thread_the_interfaces_leave_nothing_in_the_loop_once_done() {
    // Served, then the bus gone: the channel that brought them and both
    // their sources are gone, and the closure that says their lines with
    // them.
    let mut bus = Bus::start("compositor-interfaces");
    let mut world = World::new(60_000);
    let mut event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    let lines = Rc::new(RefCell::new(Vec::new()));
    let heard = Rc::clone(&lines);
    interfaces::start(
        &event_loop.handle(),
        bus.address().to_owned(),
        Callers::new(own_uid(), Roots::machine(), ALLOWED),
        move |priority, line: &str| heard.borrow_mut().push((priority, line.to_owned())),
    )
    .expect("started");
    dispatched_until(&mut event_loop, &mut world, || !lines.borrow().is_empty());
    assert_eq!(
        lines.borrow().first().cloned(),
        Some((
            Priority::Info,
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
        bus.address().to_owned(),
        Callers::new(own_uid(), Roots::machine(), ALLOWED),
        move |priority, line: &str| heard.borrow_mut().push((priority, line.to_owned())),
    )
    .expect("started");
    dispatched_until(&mut event_loop, &mut world, || {
        Rc::strong_count(&lines) == 1
    });
    let said = lines.borrow();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Warning);
    assert!(
        said[0]
            .1
            .starts_with("the privileged interfaces are not served: the session's bus failed"),
        "{said:?}"
    );
}
