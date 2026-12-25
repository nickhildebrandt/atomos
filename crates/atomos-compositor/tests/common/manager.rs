// SPDX-License-Identifier: GPL-3.0-or-later

//! The person's service manager of the test's own, on a session's bus: what
//! the session's end asks of it ([`atomos_compositor::ending`]).

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Instant;

use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_dbus::names::ObjectPath;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_testkit::bus::Bus;
use atomos_testkit::timeout::Timeout;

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
    let mut connection =
        Connection::open(bus.address(), Timeout::Answer.duration()).expect("the test's own");
    let call = Message::method_call("/org/freedesktop/systemd1", "StopUnit")
        .and_then(|call| {
            call.with_interface(ReverseDomainName::standard(
                Standard::FreeDesktop,
                "org.freedesktop.systemd1.Manager",
            ))
        })
        .and_then(|call| call.with_destination("org.freedesktop.systemd1"))
        .and_then(|call| call.with_body(vec![unit.into(), "replace".into()]))
        .expect("a call");
    connection
        .call(&call, Timeout::Answer.duration())
        .expect("the manager answered");
}
