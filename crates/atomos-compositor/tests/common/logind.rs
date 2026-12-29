// SPDX-License-Identifier: GPL-3.0-or-later

//! logind of the test's own on a system bus of the test's own --
//! atomos-testkit's logind (`atomos_testkit::logind`), which answers as
//! systemd 257's does, on atomos's own broker whose policy lets logind's
//! name be owned by the test alone, as an image's lets it be logind's --
//! kept as the compositor's tests describe it ([`Keeping`]), and told what
//! to say ([`Say`]). No machine's bus and no machine's logind is anywhere
//! near.

use std::fs::File;
use std::os::fd::OwnedFd;
use std::time::Instant;

use atomos_compositor::input::Devices;
use atomos_compositor::logind::{self, DeviceNumber, Logind};
use atomos_compositor::session::{Screen, Seat, Session};
use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_dbus::specified::{BUS, BUS_PATH, INVALID_ARGS, PROPERTIES};
use atomos_dbus::value::Value;
use atomos_journal::Said;
use atomos_journal::message::Message as JournalMessage;
use atomos_namespace::ReverseDomainName;
use atomos_testkit::bus::{Call, Record};
use atomos_testkit::logind::{
    self as stand_in, Departure, MANAGER as MANAGER_INTERFACE, SESSION as SESSION_INTERFACE, State,
};
use atomos_testkit::timeout::Timeout;

use super::devices::FakeDevices;

/// A bus of the test's own, gone when the test is: atomos-testkit's,
/// listening once it is started.
pub(crate) use atomos_testkit::bus::Bus;

/// The system bus logind is on, of the test's own: logind's name its
/// policy's alone, and its sessions' control taken on `self` alone
/// (`atomos_peer::session::control_policy`), as on a machine -- and calls
/// of [`UNSERVED`] let through to the compositor, for the test that sends
/// it one to see it let go. A system bus drops a call its policy denies
/// where no reply is waited for, without a word to anybody: the rule names
/// the very interface the call is made of, or the call never comes.
pub(crate) fn system_bus() -> Bus {
    Bus::configured(
        "compositor-logind",
        atomos_testkit::bus::Configuration::system()
            .owning(logind::LOGIND)
            .policy(&format!(
                "<busconfig><policy context=\"default\">\
                 <allow send_interface=\"{}\"/></policy></busconfig>",
                UNSERVED.word()
            ))
            .policy(&atomos_peer::session::control_policy()),
    )
}

/// The interface of the call the test's logind makes of the compositor
/// ([`Say::Call`]): one of no method the compositor serves.
const UNSERVED: ReverseDomainName = atomos_namespace::name!("Test");

/// [`system_bus`] with room for a flood of more than the compositor's
/// connection keeps while a call waits: eight times
/// `atomos_dbus::connection::QUEUED_BYTES`, a lone sender's quarter of it
/// twice what the compositor keeps, where the images' budget lets one
/// sender fill no more than a quarter of 8 MiB, and passes over the rest --
/// for the tests of what the compositor does with a flood all the same.
pub(crate) fn flooded_system_bus() -> Bus {
    Bus::configured(
        "compositor-logind",
        atomos_testkit::bus::Configuration::system()
            .owning(logind::LOGIND)
            .policy(&atomos_peer::session::control_policy())
            .outbox_budget(8 * atomos_dbus::connection::QUEUED_BYTES),
    )
}

/// How long the stand-in's words may take.
const PATIENCE: std::time::Duration = Timeout::Start.duration();

/// The ID of the session the test's logind keeps.
const SESSION_ID: &str = "31";

/// Its object: the ID escaped as logind escapes it, its leading digit as
/// `_33`.
pub(crate) const SESSION: &str = "/org/freedesktop/login1/session/_331";

/// logind's manager.
pub(crate) const MANAGER: &str = stand_in::PATH;

/// `/dev/null`'s numbers, the one device the test's logind gives.
pub(crate) const NULL: DeviceNumber = DeviceNumber {
    major: stand_in::NULL.0,
    minor: stand_in::NULL.1,
};

/// How the test's logind keeps its session.
#[derive(Debug, Clone)]
pub(crate) struct Keeping {
    /// The session's seat, where it has one.
    pub(crate) seat: Option<&'static str>,
    /// The session's virtual terminal: 0 for none.
    pub(crate) terminal: u32,
    /// Whether another program controls the session already.
    pub(crate) refuses_control: bool,
    /// Whether the session is in front when the compositor starts.
    pub(crate) active: bool,
    /// The method before whose answer the compositor is flooded, and by
    /// whom: more messages than its connection keeps while a call waits,
    /// sent to it by name, then logind's own word -- `/dev/null` given
    /// back, and the session leaving the front -- then the answer.
    pub(crate) floods_before: Option<(&'static str, Flooder)>,
    /// The call answered with a body of no method's shape, and how: a
    /// method's name, or `Get` and the property's.
    pub(crate) misanswers: Option<(&'static str, Misanswer)>,
    /// The methods polkit denies the compositor: `Inhibit`.
    pub(crate) denied: &'static [&'static str],
    /// Whether a sleep runs: an inhibitor of it is refused, as logind
    /// refuses one then.
    pub(crate) sleeping: bool,
    /// What a switch of the virtual terminal it accepts does.
    pub(crate) switches: Switch,
    /// Where the test's process is: in the session logind keeps, or in
    /// none, logind then keeping no session at all.
    pub(crate) caller: Caller,
}

/// Where the test's process is to the test's logind ([`Keeping::caller`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Caller {
    /// In the one session logind keeps: `self` is that session.
    InTheSession,
    /// In none: logind keeps no session, and `self` names none.
    InNoSession,
}

/// What a switch the test's logind accepts does ([`Keeping::switches`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Switch {
    /// Nothing: a kernel that keeps the consoles where they are.
    Unmade,
    /// Made without a word: the session is away from then on, as `Get`
    /// answers, but no `PropertiesChanged` says so -- logind's signal
    /// still on its way.
    MadeUnsaid,
    /// Made without a word, and the first this many asks of `Active` after
    /// it left unanswered, as by a logind hung for a while; the next
    /// answered.
    MadeUnanswered(u32),
    /// Made, and its word said just before the first ask of `Active` after
    /// it is answered: the signal that was on its way, arriving while the
    /// ask waits.
    MadeSaidWithTheAnswer,
}

/// Who floods the compositor ([`Keeping::floods_before`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flooder {
    /// A stranger on the bus, from a connection of their own.
    Stranger,
    /// logind itself, which never does.
    Logind,
}

/// How the test's logind answers a call of no method's shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Misanswer {
    /// With nothing in the answer's body.
    Empty,
    /// With a property of no property's type: a structure of one byte.
    WrongType,
}

impl Default for Keeping {
    fn default() -> Self {
        Self {
            seat: Some("seat0"),
            terminal: 2,
            refuses_control: false,
            active: true,
            floods_before: None,
            misanswers: None,
            denied: &[],
            sleeping: false,
            switches: Switch::Unmade,
            caller: Caller::InTheSession,
        }
    }
}

impl Keeping {
    /// The machine logind keeps, as this says.
    fn state(&self) -> State {
        let mut session = stand_in::Session::graphical(SESSION_ID, 1000);
        session.seat = self.seat.map(ToOwned::to_owned);
        session.terminal = self.terminal;
        session.active = self.active;
        // Another program's connection, which no connection of the test's
        // is.
        session.controller = self.refuses_control.then(|| ":1.4242".to_owned());
        let mut state = State::of(session);
        state.sleeping = self.sleeping;
        state.denied = self.denied.iter().map(|&name| name.to_owned()).collect();
        if self.caller == Caller::InNoSession {
            state.sessions.clear();
        }
        state
    }
}

/// What the test asks its logind to say.
#[derive(Clone, Copy)]
pub(crate) enum Say {
    /// `PauseDevice` of `/dev/null`, of this kind.
    Pause(&'static str),
    /// `PauseDevice` with arguments of the wrong types.
    PauseMalformed,
    /// `ResumeDevice` of `/dev/null`, opened again.
    Resume,
    /// `ResumeDevice` without a descriptor.
    ResumeMalformed,
    /// `PropertiesChanged`: `Active` with its value, or said changed
    /// without it (the session's value then this one).
    Active(bool, bool),
    /// `PropertiesChanged` of the seat's interface.
    OtherInterface,
    /// `PropertiesChanged` of the session, not of `Active`.
    OtherProperty,
    /// `PropertiesChanged` with arguments of the wrong types.
    PropertiesMalformed,
    /// A signal of the session's interface the compositor does not read,
    /// sent to it by name.
    Unread,
    /// `Lock` on the session.
    Lock,
    /// `Unlock` on the session.
    Unlock,
    /// `PrepareForSleep` on the manager: about to sleep, or woke.
    Sleep(bool),
    /// `PrepareForSleep` with an argument of the wrong type.
    SleepMalformed,
    /// A signal of the manager's the compositor does not read
    /// (`SessionNew`), sent to it by name, past its match rules.
    ManagerOther,
    /// `PrepareForSleep` on the session's object rather than the
    /// manager's, sent to it by name, past its match rules.
    SleepOnTheSession,
    /// A method call to the compositor, which it does not serve.
    Call,
    /// logind lets its name go: it stopped.
    Leave,
    /// `NameOwnerChanged` of logind's name, sent by the test's logind
    /// rather than the bus, to the compositor by name.
    ForgedOwner,
}

/// The test's logind: atomos-testkit's stand-in, keeping the session as a
/// [`Keeping`] says and departing where it says, serving until it is
/// dropped.
pub(crate) struct LogindStandIn {
    logind: stand_in::Logind,
}

impl LogindStandIn {
    /// logind on `bus`, keeping its session as `keeping` says: serving
    /// once this returns.
    pub(crate) fn start(bus: &Bus, keeping: Keeping) -> Self {
        let address = bus.address().to_owned();
        let state = keeping.state();
        let mut switched = Switched::default();
        let logind = stand_in::Logind::faulty(bus, state, move |call, state| {
            switched
                .departed(keeping.switches, call, state)
                .or_else(|| departed(&keeping, &address, call, state))
        });
        Self { logind }
    }

    /// Every call made so far: its method and its arguments of text,
    /// truth and number, as words.
    pub(crate) fn calls(&self) -> Vec<String> {
        worded(&self.logind.calls())
    }

    /// The object each call of `member` made so far was made on, in order.
    pub(crate) fn paths_of(&self, member: &str) -> Vec<String> {
        self.logind
            .calls()
            .into_iter()
            .filter(|call| call.member == member)
            .map(|call| call.path)
            .collect()
    }

    /// Every call made of it, read where the test's logind is not at hand:
    /// a screen of the test's own reads what logind was asked by the time
    /// it is told something.
    pub(crate) fn record(&self) -> Calls {
        Calls(self.logind.record())
    }

    /// The session another user's from now on: logind's owner checks
    /// refuse the compositor.
    pub(crate) fn hand_to_another(&self) {
        self.logind.change(|state| state.sessions[0].foreign = true);
    }

    /// A sleep begun, its word not yet said: an inhibitor of sleep is
    /// refused from now on, as logind refuses one while a sleep runs, before
    /// the compositor reads `PrepareForSleep(true)`.
    pub(crate) fn sleep_unsaid(&self) {
        self.logind.change(|state| state.sleeping = true);
    }

    /// Whether logind holds the session locked: the last `LockedHint` it
    /// took.
    pub(crate) fn locked_hint(&self) -> bool {
        self.logind.state().sessions[0].locked_hint
    }

    /// How many inhibitors were handed out, and how many of them the
    /// compositor still holds.
    pub(crate) fn inhibitors(&self) -> (usize, usize) {
        self.logind.inhibitors()
    }

    /// logind says `said`, once this returns: a change of the session made
    /// and said in one step, before the answer to any call the compositor
    /// makes after, as logind's one thread says it.
    pub(crate) fn say(&self, said: Say) {
        // The compositor: whoever called last.
        let to = self
            .logind
            .calls()
            .last()
            .map(|call| call.sender.clone())
            .expect("the compositor known");
        let to = to.as_str();
        let null = || vec![NULL.major.into(), NULL.minor.into()];
        let session = |member: &str, body: Vec<Value>| {
            Message::signal(SESSION, SESSION_INTERFACE, member)
                .and_then(|signal| signal.with_body(body))
                .expect("a signal")
        };
        let addressed = |message: Message| message.with_destination(to).expect("addressed");
        let changed = |interface: ReverseDomainName, name: &str| {
            stand_in::properties_changed(SESSION, interface, Vec::new(), &[name])
        };
        self.logind.send(match said {
            Say::Active(value, true) => return self.logind.set_active(SESSION_ID, value),
            Say::Active(value, false) => {
                return self.logind.announce(move |state| {
                    state.sessions[0].active = value;
                    vec![stand_in::properties_changed(
                        SESSION,
                        SESSION_INTERFACE,
                        Vec::new(),
                        &["Active"],
                    )]
                });
            }
            Say::Sleep(sleeping) => return self.logind.sleep(sleeping),
            Say::Leave => return self.logind.release(),
            Say::Pause(kind) => stand_in::pause_device(SESSION, stand_in::NULL, kind),
            Say::PauseMalformed => session("PauseDevice", vec!["pause".into()]),
            Say::Resume => stand_in::resume_device(SESSION, stand_in::NULL, self::null()),
            Say::ResumeMalformed => session("ResumeDevice", null()),
            Say::OtherInterface => stand_in::properties_changed(
                SESSION,
                stand_in::SEAT,
                vec![("Active", false.into())],
                &[],
            ),
            Say::OtherProperty => changed(SESSION_INTERFACE, "IdleHint"),
            Say::PropertiesMalformed => Message::signal(SESSION, PROPERTIES, "PropertiesChanged")
                .and_then(|signal| signal.with_body(vec![7_u32.into()]))
                .expect("a signal"),
            Say::Unread => addressed(session("Unread", Vec::new())),
            Say::Lock => stand_in::lock(SESSION),
            Say::Unlock => stand_in::unlock(SESSION),
            Say::SleepMalformed => Message::signal(MANAGER, MANAGER_INTERFACE, "PrepareForSleep")
                .and_then(|signal| signal.with_body(vec!["now".into()]))
                .expect("a signal"),
            Say::ManagerOther => addressed(stand_in::session_new("32", SESSION)),
            Say::SleepOnTheSession => addressed(
                Message::signal(SESSION, MANAGER_INTERFACE, "PrepareForSleep")
                    .and_then(|signal| signal.with_body(vec![true.into()]))
                    .expect("a signal"),
            ),
            Say::Call => Message::method_call(SESSION, "Hello")
                .and_then(|call| call.with_interface(UNSERVED))
                .and_then(|call| call.with_destination(to))
                .map(|call| call.with_flags(atomos_dbus::message::Flags::NO_REPLY_EXPECTED))
                .expect("a call"),
            Say::ForgedOwner => addressed(
                Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
                    .and_then(|forged| {
                        forged.with_body(vec![logind::LOGIND.into(), "".into(), "".into()])
                    })
                    .expect("a signal"),
            ),
        });
    }
}

/// The calls made of a test's logind ([`LogindStandIn::record`]).
#[derive(Debug, Clone)]
pub(crate) struct Calls(Record);

impl Calls {
    /// Every call made so far, as [`LogindStandIn::calls`] words them.
    pub(crate) fn read(&self) -> Vec<String> {
        worded(&self.0.calls())
    }
}

/// Each of `calls`: its method and its arguments of text, truth and
/// number, as words.
fn worded(calls: &[Call]) -> Vec<String> {
    calls
        .iter()
        .map(|call| {
            let arguments: Vec<String> = call
                .body
                .iter()
                .map(|argument| match argument {
                    Value::String(text) => text.clone(),
                    Value::Boolean(truth) => u8::from(*truth).to_string(),
                    Value::Uint32(number) => number.to_string(),
                    _ => String::new(),
                })
                .collect();
            format!("{} {}", call.member, arguments.join(" "))
                .trim_end()
                .to_owned()
        })
        .collect()
}

/// What a switch the test's logind accepted left to do
/// ([`Keeping::switches`]): the asks of `Active` it leaves unanswered from
/// there on, and those before whose answer it says the session's leaving.
#[derive(Debug, Default)]
struct Switched {
    unanswered: u32,
    foretold: u32,
}

impl Switched {
    /// Where a switch made as `switches` says departs from logind's answer
    /// to `call`: a switch to [`TERMINAL`] polkit allows takes the session
    /// away, unsaid, before it is answered; an ask of `Active` after it goes unanswered,
    /// or is answered after the word of the session's leaving.
    fn departed(
        &mut self,
        switches: Switch,
        call: &Message,
        state: &mut State,
    ) -> Option<Departure> {
        let member = call.member().map_or_default(ToString::to_string);
        if switches != Switch::Unmade
            && member == "SwitchTo"
            && call.body().ok().and_then(|body| body.first()?.uint32()) == Some(TERMINAL)
            && !state.denied.iter().any(|denied| denied == "SwitchTo")
        {
            state.sessions[0].active = false;
            self.unanswered = match switches {
                Switch::MadeUnanswered(asks) => asks,
                _ => 0,
            };
            self.foretold = u32::from(switches == Switch::MadeSaidWithTheAnswer);
            return Some(Departure::Before(Vec::new()));
        }
        let asks_active = member == "Get"
            && call
                .body()
                .is_ok_and(|body| body.get(1) == Some(&Value::from("Active")));
        if asks_active && self.unanswered > 0 {
            self.unanswered -= 1;
            return Some(Departure::Instead(Vec::new()));
        }
        if asks_active && self.foretold > 0 {
            self.foretold -= 1;
            return Some(Departure::Before(vec![stand_in::properties_changed(
                SESSION,
                SESSION_INTERFACE,
                vec![("Active", state.sessions[0].active.into())],
                &[],
            )]));
        }
        None
    }
}

/// The one virtual terminal the test's seat switches to: any other is
/// refused, as logind refuses a terminal the seat has not.
const TERMINAL: u32 = 3;

/// Where the test's logind departs from logind's answer to `call`, as
/// `keeping` says: a flood before it, or an answer of no method's shape
/// instead -- and a switch to a terminal but [`TERMINAL`] refused.
fn departed(
    keeping: &Keeping,
    address: &str,
    call: &Message,
    state: &mut State,
) -> Option<Departure> {
    let member = call.member().map_or_default(ToString::to_string);
    if member == "SwitchTo"
        && call.body().ok().and_then(|body| body.first()?.uint32()) != Some(TERMINAL)
    {
        return Some(Departure::Instead(vec![atomos_testkit::bus::refusal(
            call,
            INVALID_ARGS,
            "Invalid virtual terminal",
        )]));
    }
    if let Some((_, flooder)) = keeping
        .floods_before
        .filter(|(method, _)| member == *method)
    {
        let to = call.sender().map(ToString::to_string).expect("a caller");
        let mut before = match flooder {
            Flooder::Stranger => {
                let mut stranger =
                    Connection::open(address, PATIENCE).expect("a stranger's connection");
                for junk in flood(&to) {
                    stranger.send(&junk, PATIENCE).expect("sent");
                }
                // Every one delivered before logind's own goes: the bus
                // keeps the order of each sender's messages, not across
                // senders.
                stranger
                    .call(&driver("GetId"), PATIENCE)
                    .expect("the bus answered after the flood");
                Vec::new()
            }
            Flooder::Logind => flood(&to),
        };
        // logind's own word: `/dev/null` given back, and the session
        // leaving the front.
        state.sessions[0].active = false;
        before.push(stand_in::resume_device(SESSION, stand_in::NULL, null()));
        before.push(stand_in::properties_changed(
            SESSION,
            SESSION_INTERFACE,
            vec![("Active", false.into())],
            &[],
        ));
        return Some(Departure::Before(before));
    }
    let asked = match call.body().ok().and_then(|body| body.get(1)?.string()) {
        Some(property) if member == "Get" => format!("Get {property}"),
        _ => member,
    };
    let (_, how) = keeping
        .misanswers
        .filter(|(misanswered, _)| *misanswered == asked)?;
    let body = match how {
        Misanswer::Empty => Vec::new(),
        Misanswer::WrongType => vec![Value::Variant(Box::new(Value::Struct(vec![0_u8.into()])))],
    };
    Some(Departure::Instead(vec![atomos_testkit::bus::answer(
        call, body,
    )]))
}

/// The flood [`Keeping::floods_before`] sends: [`FLOOD`] signals of a
/// mebibyte each, to `to` by name, more bytes than the compositor's
/// connection keeps while a call waits.
fn flood(to: &str) -> Vec<Message> {
    let junk = "x".repeat(1 << 20);
    (0..FLOOD)
        .map(|_| {
            Message::signal("/org/example", atomos_namespace::name!("Test"), "Junk")
                .and_then(|junk_signal| junk_signal.with_body(vec![junk.as_str().into()]))
                .and_then(|junk_signal| junk_signal.with_destination(to))
                .expect("a signal")
        })
        .collect()
}

/// How many signals the flood is.
const FLOOD: usize = 20;

/// A call of the bus's own method `member`.
fn driver(member: &str) -> Message {
    Message::method_call(BUS_PATH, member)
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination(BUS.word()))
        .expect("a call of the bus")
}

/// The seat of the test's session on the logind of `bus`, with devices of
/// the test's own that bring nothing.
pub(crate) fn seat(bus: &Bus) -> Seat {
    seat_with(bus, FakeDevices::none())
}

/// The seat of the test's session on the logind of `bus`, its input read
/// by `devices`.
pub(crate) fn seat_with(bus: &Bus, devices: impl Devices + 'static) -> Seat {
    let logind = Logind::connect_to_session(Some(bus.address())).expect("logind");
    Seat::with_devices(logind, devices)
}

/// The seat of the test's session on the logind of `bus`, its devices read
/// through libinput: the machine's input devices are offered to it, and the
/// test's logind refuses every one, so libinput goes on without them.
pub(crate) fn libinput_seat(bus: &Bus) -> Seat {
    let logind = Logind::connect_to_session(Some(bus.address())).expect("logind");
    Seat::new(logind).expect("the seat's devices")
}

/// What `session` said once it read what logind said.
pub(crate) fn said_by_logind<S: Screen>(session: &mut Session<S>) -> Vec<Said> {
    let started = Instant::now();
    loop {
        session
            .read_logind(session.now_us().expect("the clock"))
            .expect("logind read");
        let said = session.take_said();
        if !said.is_empty() {
            return said;
        }
        assert!(started.elapsed() < Timeout::Answer.duration(), "never said");
    }
}

/// What `session` said once it read what logind said, until it said an
/// entry of `wanted`: a line it said before the change -- a question
/// refused while away, say -- is no word of the change, and a test that
/// took it for one went on before the session had read logind (measurement
/// 0476). The entry is found by its message, never by its prose (decision
/// 0256).
pub(crate) fn said_by_logind_until<S: Screen>(
    session: &mut Session<S>,
    wanted: &JournalMessage,
) -> Vec<Said> {
    let started = Instant::now();
    let mut said = Vec::new();
    loop {
        session
            .read_logind(session.now_us().expect("the clock"))
            .expect("logind read");
        said.extend(session.take_said());
        if said
            .iter()
            .any(|(_, message, _)| message.name == wanted.name)
        {
            return said;
        }
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "never said {}: {said:?}",
            wanted.name
        );
    }
}

/// A descriptor of `/dev/null`, as logind hands one over.
pub(crate) fn null() -> OwnedFd {
    OwnedFd::from(File::open("/dev/null").expect("/dev/null"))
}
