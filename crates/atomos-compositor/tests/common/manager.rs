// SPDX-License-Identifier: GPL-3.0-or-later

//! The person's service manager of the test's own, on a session's bus: what
//! the session's end asks of it ([`atomos_compositor::ending`]), and its
//! start ([`atomos_compositor::starting`]). It is a connection of the
//! test's process, which the system's manager of the test's own names the
//! person's manager (`atomos_testkit::user_manager`).

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Instant;

use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_dbus::names::ObjectPath;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_systemd_client::Call;
use atomos_systemd_client::anchor::UserInstance;
use atomos_systemd_client::manager::{self, Instance, Job, Mode};
use atomos_testkit::bus::Bus;
use atomos_testkit::timeout::Timeout;
use atomos_testkit::user_manager::anchored;

/// A `StopUnit` the manager was asked, and whether the compositor's socket
/// was still there when it came.
pub(crate) struct Asked {
    /// The call.
    pub(crate) call: Message,
    /// Whether the socket was there.
    pub(crate) socket_there: bool,
}

/// The person's service manager of the test's own on `bus`, on a thread:
/// it holds systemd's name and answers every `StopUnit` it is asked with a
/// job, as systemd does, handing the test each call and whether `socket`
/// was still there when it came. At the first it lets `stopping` go, as
/// systemd stops the graphical session's apps: a client's end of its
/// connection, which leaves the compositor then.
pub(crate) fn manager(
    bus: &Bus,
    socket: PathBuf,
    stopping: impl Send + 'static,
) -> mpsc::Receiver<Asked> {
    let mut connection =
        Connection::open(bus.address(), Timeout::Answer.duration()).expect("a manager");
    let taken = connection
        .request_name(
            const { ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1") },
            4,
            Timeout::Answer.duration(),
        )
        .expect("asked for the name");
    assert_eq!(taken, 1, "the manager's name taken");
    let (sender, asked) = mpsc::channel();
    std::thread::spawn(move || {
        let mut stopping = Some(stopping);
        let deadline = Instant::now() + Timeout::Answer.duration();
        while Instant::now() < deadline {
            // The bus gone with its test ends the manager too.
            let Ok(received) =
                connection.receive(deadline.saturating_duration_since(Instant::now()))
            else {
                return;
            };
            let Some(call) = received else {
                continue;
            };
            if call.member().map(ToString::to_string).as_deref() != Some("StopUnit") {
                continue;
            }
            let socket_there = socket.exists();
            let job = ObjectPath::read("/org/freedesktop/systemd1/job/7").expect("a path");
            let answer = Message::method_return(&call)
                .and_then(|answer| answer.with_body(vec![job.into()]))
                .expect("an answer");
            connection
                .send(&answer, Timeout::Answer.duration())
                .expect("answered");
            drop(stopping.take());
            if sender.send(Asked { call, socket_there }).is_err() {
                return;
            }
        }
    });
    asked
}

/// The test's own `StopUnit` of `unit` on `bus`, answered by the
/// [`manager`] there: what follows every call the compositor made before
/// it, which the manager was asked first.
pub(crate) fn stop_as_the_test(bus: &Bus, unit: &str) {
    let manager = holder(bus);
    as_the_test(
        bus,
        manager::stop_unit(Instance::User(&manager), unit, Mode::Replace),
    );
}

/// The test's own `StartUnit` of `unit` on `bus`, answered by the
/// [`starter`] there, as [`stop_as_the_test`].
pub(crate) fn start_as_the_test(bus: &Bus, unit: &str) {
    let manager = holder(bus);
    as_the_test(
        bus,
        manager::start_unit(Instance::User(&manager), unit, Mode::Replace),
    );
}

/// The holder of systemd's name on `bus` now, the test's own manager,
/// anchored as the test's process it is.
fn holder(bus: &Bus) -> UserInstance {
    let holder = bus
        .connect()
        .name_owner("org.freedesktop.systemd1", Timeout::Answer.duration())
        .expect("the bus answered")
        .expect("the manager holds its name");
    anchored(&holder)
}

/// The test's own `call` on `bus`, answered by the manager there.
fn as_the_test(bus: &Bus, call: Result<Call<Job>, atomos_systemd_client::Error>) {
    let call = call.expect("a call");
    let mut connection =
        Connection::open(bus.address(), Timeout::Answer.duration()).expect("the test's own");
    call.on(&mut connection, Timeout::Answer.duration())
        .expect("the manager answered");
}

/// What the person's service manager of [`starter`] answers a `StartUnit`.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Answer {
    /// A job, as systemd queues one.
    Job,
    /// A refusal, by its error's name and text.
    Refused(ReverseDomainName, &'static str),
    /// The first start answered as the bus answers a call whose callee
    /// left before it answered (`NoReply`), the manager gone from the bus
    /// then and come again under another connection, which answers every
    /// later start with a job.
    GoneOnce,
}

/// A connection to the bus at `address` that holds systemd's name.
fn holding_the_name(address: &str) -> Connection {
    let mut connection = Connection::open(address, Timeout::Answer.duration()).expect("a manager");
    let taken = connection
        .request_name(
            const { ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1") },
            4,
            Timeout::Answer.duration(),
        )
        .expect("asked for the name");
    assert_eq!(taken, 1, "the manager's name taken");
    connection
}

/// The person's service manager of the test's own on `bus`, on a thread:
/// it takes systemd's name -- once the test calls this, so that a test
/// may start it after its caller -- and answers every `StartUnit` it is
/// asked with `answer`, handing the test each call.
pub(crate) fn starter(bus: &Bus, answer: Answer) -> mpsc::Receiver<Message> {
    let address = bus.address().to_owned();
    let mut connection = holding_the_name(&address);
    let (sender, asked) = mpsc::channel();
    std::thread::spawn(move || {
        let mut answer = answer;
        let deadline = Instant::now() + Timeout::Answer.duration();
        while Instant::now() < deadline {
            // The bus gone with its test ends the manager too.
            let Ok(received) =
                connection.receive(deadline.saturating_duration_since(Instant::now()))
            else {
                return;
            };
            let Some(call) = received else {
                continue;
            };
            if call.member().map(ToString::to_string).as_deref() != Some("StartUnit") {
                continue;
            }
            let answered = match answer {
                Answer::Job => {
                    let job = ObjectPath::read("/org/freedesktop/systemd1/job/9").expect("a path");
                    Message::method_return(&call)
                        .and_then(|answered| answered.with_body(vec![job.into()]))
                }
                Answer::Refused(name, text) => Message::error(&call, name, text),
                Answer::GoneOnce => Message::error(
                    &call,
                    atomos_dbus::specified::NO_REPLY,
                    "the callee left the bus",
                ),
            }
            .expect("an answer");
            connection
                .send(&answered, Timeout::Answer.duration())
                .expect("answered");
            if matches!(answer, Answer::GoneOnce) {
                // Gone, its name released with its connection, and come
                // again.
                drop(connection);
                connection = holding_the_name(&address);
                answer = Answer::Job;
            }
            if sender.send(call).is_err() {
                return;
            }
        }
    });
    asked
}
