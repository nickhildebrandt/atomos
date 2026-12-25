// SPDX-License-Identifier: GPL-3.0-or-later

//! A service the test plays on one of its buses -- logind and systemd, the
//! notification server -- on a thread of its own: it owns its names,
//! answers each call as the test says, keeps every call it was made, and
//! sends the signals the test hands it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_dbus::message::{Kind, Message};
use atomos_dbus::value::Value;
use atomos_namespace::ReverseDomainName;
use atomos_testkit::timeout::Timeout;

use super::bus::Bus;

/// What a played service answers a call.
pub(crate) enum Reply {
    /// Its answer, with this body.
    Values(Vec<Value>),
    /// Its refusal, as this error.
    Refused(&'static str),
    /// These messages sent first, then its answer with this body: what
    /// reaches the caller while its call waits.
    After(Vec<Message>, Vec<Value>),
}

/// How a played service answers.
pub(crate) type Answerer = Box<dyn FnMut(&Message) -> Reply + Send>;

/// A service played on a bus.
pub(crate) struct Peer {
    calls: Arc<Mutex<Vec<Message>>>,
    outgoing: mpsc::Sender<Message>,
    stopped: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Peer {
    /// The service owning `names` on `bus`, answering by `answer`; serving
    /// once this returns.
    pub(crate) fn start(bus: &Bus, names: &[ReverseDomainName], mut answer: Answerer) -> Self {
        let mut connection = bus.connect();
        for name in names {
            let owned = connection
                .request_name(*name, 4, Timeout::Answer.duration())
                .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
            assert_eq!(owned, 1, "{name} owned");
        }
        let calls = Arc::new(Mutex::new(Vec::new()));
        let stopped = Arc::new(AtomicBool::new(false));
        let (outgoing, signals) = mpsc::channel::<Message>();
        let thread = {
            let calls = Arc::clone(&calls);
            let stopped = Arc::clone(&stopped);
            std::thread::spawn(move || {
                while !stopped.load(Ordering::Relaxed) {
                    while let Ok(signal) = signals.try_recv() {
                        if connection
                            .send(&signal, Timeout::Answer.duration())
                            .is_err()
                        {
                            return;
                        }
                    }
                    let Ok(received) = connection.receive(Duration::from_millis(5)) else {
                        return;
                    };
                    let Some(call) = received.filter(|call| call.kind() == Kind::MethodCall) else {
                        continue;
                    };
                    let reply = match answer(&call) {
                        Reply::Values(body) => {
                            Message::method_return(&call).and_then(|answer| answer.with_body(body))
                        }
                        Reply::Refused(name) => Message::error(&call, name, "refused by the test"),
                        Reply::After(first, body) => {
                            for message in &first {
                                if connection
                                    .send(message, Timeout::Answer.duration())
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            Message::method_return(&call).and_then(|answer| answer.with_body(body))
                        }
                    }
                    .expect("an answer");
                    calls.lock().expect("the calls").push(call);
                    if connection.send(&reply, Timeout::Answer.duration()).is_err() {
                        return;
                    }
                }
            })
        };
        Self {
            calls,
            outgoing,
            stopped,
            thread: Some(thread),
        }
    }

    /// The bodies of the calls of `member` made so far, in order.
    pub(crate) fn calls(&self, member: &str) -> Vec<Vec<Value>> {
        self.calls
            .lock()
            .expect("the calls")
            .iter()
            .filter(|call| call.member().map(ToString::to_string).as_deref() == Some(member))
            .map(|call| call.body().map_or_default(<[Value]>::to_vec))
            .collect()
    }

    /// The members of every call answered so far, in order.
    pub(crate) fn asked(&self) -> Vec<String> {
        self.calls
            .lock()
            .expect("the calls")
            .iter()
            .map(|call| call.member().map_or_default(ToString::to_string))
            .collect()
    }

    /// Who made the calls of `member` so far, by their unique names.
    pub(crate) fn callers(&self, member: &str) -> Vec<String> {
        self.calls
            .lock()
            .expect("the calls")
            .iter()
            .filter(|call| call.member().map(ToString::to_string).as_deref() == Some(member))
            .filter_map(|call| call.sender().map(ToString::to_string))
            .collect()
    }

    /// Sends `signal`.
    pub(crate) fn emit(&self, signal: Message) {
        self.outgoing.send(signal).expect("the service runs");
    }

    /// The service gone from the bus once this returns: its connection
    /// closed, its names let go of -- as a service that exits.
    pub(crate) fn stop(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.stop();
    }
}
