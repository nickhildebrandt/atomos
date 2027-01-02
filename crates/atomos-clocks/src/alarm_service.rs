// SPDX-License-Identifier: GPL-3.0-or-later

//! Clocks' side of the alarm service (decision 0138): the alarms and
//! timers are the service's, which keeps them, rings them and wakes the
//! machine for them while Clocks is closed; Clocks shows them and asks for
//! every change.
//!
//! The client asks the service on the session bus by its name, which the
//! bus starts the service for where it is not running (D-Bus activation):
//! each call and its answer, and each `Changed`, made and read by
//! atomos-dbus from the interface's one description
//! ([`atomos_clocks_interface::interface`]), GDBus only carrying their
//! bytes ([`atomos_desktop_kit::carried`]) until Clocks leaves GLib.
//! It holds the latest records the service said -- answering `Get`, or in
//! its `Changed` signal, which says them all after every change -- and asks
//! `Get` again whenever the bus says the name came to an owner --
//! `NameOwnerChanged` of the bus alone, never a stranger's of the same
//! name -- so that a service started anew is read anew. Every change is asked and none made here: what the
//! window shows is what the service holds, once it said so. A call the
//! service refuses, or that reaches no service, is said to the journal and
//! kept as [`AlarmService::failure`]; a change not made is told to the
//! window, which says so in a toast ([`AlarmService::connect_refused`]).
//! Clocks goes on showing what it last read.
//!
//! A timer's record counts its end on the boot clock of the boot it was
//! written in; the client reads the boot's identity, so that a timer of
//! this boot counts by its own clock ([`AlarmService::moment`]).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use atomos_clocks_interface::files;
use atomos_clocks_interface::interface::{self, Call};
use atomos_clocks_model::moment::Moment;
use atomos_clocks_model::record::Record;
use atomos_dbus::message::Message;
use atomos_dbus::specified;
use atomos_dbus::value::Value;
use atomos_desktop_kit::carried;
use atomos_journal::Priority;
use gio::prelude::*;

use crate::clock::Clock;

/// Why a call could not be asked.
#[derive(Debug, thiserror::Error)]
enum Unasked {
    /// The client has no bus.
    #[error("the session bus could not be reached")]
    Unreached,
    /// The call could not be made of the service's name.
    #[error("the call could not be made")]
    Unmade(#[from] atomos_dbus::message::Error),
}

/// The bus's signal that a name's owner changed.
const NAME_OWNER_CHANGED: &str = "NameOwnerChanged";

/// How long a call waits for its answer: GDBus's own default, which the
/// client asked with before.
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(25);

/// What a client calls when the records change, with itself.
type Listener = Rc<dyn Fn(&AlarmService)>;

/// What a client calls when a change was not made.
type Refused = Rc<dyn Fn()>;

/// The shared state of a client.
struct Inner {
    /// The bus, where one could be reached.
    connection: Option<gio::DBusConnection>,
    /// The service's name on it.
    name: String,
    /// The alarms' records, as last said.
    alarms: RefCell<Vec<Record>>,
    /// The timers' records, as last said.
    timers: RefCell<Vec<Record>>,
    /// Whether the service answered `Get` once.
    read: Cell<bool>,
    /// How many `Changed` the client took: an answer to `Get` asked before
    /// the last of them says older records, and is passed over.
    changes: Cell<u64>,
    /// Who is told when the records change.
    listeners: RefCell<Vec<Listener>>,
    /// Who is told when a change was not made.
    refused: RefCell<Vec<Refused>>,
    /// The boot's identity, once read.
    boot: RefCell<String>,
    /// The last call that failed, and why.
    failure: RefCell<Option<String>>,
    /// The subscription to `Changed`.
    subscription: RefCell<Option<gio::SignalSubscription>>,
    /// The subscription to the bus's `NameOwnerChanged`.
    owners: RefCell<Option<gio::SignalSubscription>>,
}

/// A client of the alarm service.
#[derive(Clone)]
pub struct AlarmService {
    /// Its state, shared with the bus's callbacks.
    inner: Rc<Inner>,
}

impl std::fmt::Debug for AlarmService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AlarmService")
            .field("name", &self.inner.name)
            .field("alarms", &self.inner.alarms.borrow().len())
            .field("timers", &self.inner.timers.borrow().len())
            .finish_non_exhaustive()
    }
}

impl AlarmService {
    /// The client of the service on the session bus, under its own name;
    /// one without a bus, said to the journal, where the bus cannot be
    /// reached.
    #[must_use]
    pub fn session() -> Self {
        Self::on(
            reached(gio::bus_get_sync(
                gio::BusType::Session,
                gio::Cancellable::NONE,
            )),
            interface::NAME.word(),
        )
    }

    /// The client of the service named `name` on `connection`, which reads
    /// it at once and follows it.
    #[must_use]
    pub fn on(connection: Option<gio::DBusConnection>, name: &str) -> Self {
        let client = Self {
            inner: Rc::new(Inner {
                connection,
                name: name.to_owned(),
                alarms: RefCell::default(),
                timers: RefCell::default(),
                read: Cell::new(false),
                changes: Cell::new(0),
                listeners: RefCell::default(),
                refused: RefCell::default(),
                boot: RefCell::default(),
                failure: RefCell::default(),
                subscription: RefCell::default(),
                owners: RefCell::default(),
            }),
        };
        client.follow();
        client.read_boot();
        client
    }

    /// Subscribes to `Changed` and to the name's owner, then asks `Get`.
    fn follow(&self) {
        let Some(connection) = &self.inner.connection else {
            self.failed(
                false,
                "the alarm service could not be read: the session bus could not be reached",
            );
            return;
        };
        let weak = Rc::downgrade(&self.inner);
        // Of the name's owner alone, as GDBus follows it: a stranger's
        // `Changed` is never heard.
        let subscription = carried::subscribe(
            connection,
            Some(&self.inner.name),
            Some(interface::PATH),
            interface::INTERFACE.word(),
            interface::CHANGED,
            // A signal that does not read is none the service sent.
            move |signal| {
                let body = signal.map(|signal| signal.body().unwrap_or_default().to_vec());
                Self::heard(&weak, &body.unwrap_or_default());
            },
        );
        self.inner.subscription.replace(Some(subscription));
        let weak = Rc::downgrade(&self.inner);
        // The bus's own word alone: GDBus hands over a signal of the bus's
        // name only where the bus sent it, so a stranger's forgery is
        // never heard. Not GDBus's watch of the name, whose handler of a
        // name gone takes a connection, which GDBus gives none of once
        // the connection is closed.
        let owners = carried::subscribe(
            connection,
            Some(specified::BUS.word()),
            Some(specified::BUS_PATH),
            specified::BUS.word(),
            NAME_OWNER_CHANGED,
            move |signal| Self::owner_changed(&weak, signal),
        );
        self.inner.owners.replace(Some(owners));
        self.get();
    }

    /// Reads the boot's identity, off the main thread.
    fn read_boot(&self) {
        let weak = Rc::downgrade(&self.inner);
        glib::spawn_future_local(async move {
            let read = gio::File::for_path(files::BOOT_ID)
                .load_contents_future()
                .await;
            Self::booted(&weak, read.ok().and_then(|(bytes, _)| files::boot(&bytes)));
        });
    }

    /// The boot's identity read, for a client that may be gone since it
    /// asked: kept, and the listeners told, where it is not.
    fn booted(client: &Weak<Inner>, boot: Option<String>) {
        if let (Some(inner), Some(boot)) = (client.upgrade(), boot) {
            inner.boot.replace(boot);
            Self { inner }.told();
        }
    }

    /// Asks the service for every alarm and timer.
    fn get(&self) {
        let weak = Rc::downgrade(&self.inner);
        let asked = self.inner.changes.get();
        self.asked(
            &Call::Get,
            move |answer| Self::answered(&weak, asked, answer.body().unwrap_or_default()),
            || {},
        );
    }

    /// The service's answer to `Get`, asked when the client had taken
    /// `asked` of its `Changed`, to a client that may be gone since it
    /// asked: taken where it is not and no `Changed` was taken since --
    /// the answer comes back through a task of the loop's, after a
    /// `Changed` the service sent later may have been heard, and then it
    /// says older records.
    fn answered(client: &Weak<Inner>, asked: u64, body: &[Value]) {
        let current = client
            .upgrade()
            .filter(|inner| inner.changes.get() == asked);
        let _ = current.map(|inner| Self { inner }.said(body));
    }

    /// A `Changed` the service said, to a client that may be gone since:
    /// taken where it is not, and counted where it reads.
    fn heard(client: &Weak<Inner>, body: &[Value]) {
        let _ = client.upgrade().map(|inner| {
            let taken = Self {
                inner: Rc::clone(&inner),
            }
            .said(body);
            inner.changes.set(inner.changes.get() + u64::from(taken));
        });
    }

    /// The bus said, in `signal`, that a name's owner changed: where the
    /// service's name came to an owner, a client that is not gone reads it
    /// anew. A signal that does not read, or of another name or of the
    /// owner gone, is passed over.
    fn owner_changed(client: &Weak<Inner>, signal: carried::Heard) {
        let signal = signal.ok();
        let body = signal
            .as_ref()
            .and_then(|signal| signal.body().ok())
            .unwrap_or_default();
        let names: Vec<&str> = body.iter().filter_map(Value::string).collect();
        let reread = client.upgrade().filter(|inner| {
            matches!(names.as_slice(), [name, _, owner] if *name == inner.name && !owner.is_empty())
        });
        let _ = reread.map(|inner| Self { inner }.get());
    }

    /// A call failed, for a client that may be gone since it asked: said
    /// where it is not.
    fn failed_for(client: &Weak<Inner>, change: bool, why: &str) {
        if let Some(inner) = client.upgrade() {
            Self { inner }.failed(change, why);
        }
    }

    /// Takes what the service said, an `aa{sv}aa{sv}`, and tells the
    /// listeners; a body of another shape is passed over. Whether it was
    /// taken.
    fn said(&self, body: &[Value]) -> bool {
        let Some((alarms, timers)) = interface::said(body) else {
            return false;
        };
        self.inner.alarms.replace(alarms);
        self.inner.timers.replace(timers);
        self.inner.read.set(true);
        self.told();
        true
    }

    /// Tells every listener the records changed.
    fn told(&self) {
        let listeners: Vec<Listener> = self.inner.listeners.borrow().clone();
        for listener in listeners {
            listener(self);
        }
    }

    /// Asks the service `call`; a refusal, or no service, is said to the
    /// journal and kept. What changes comes back in `Changed`.
    pub fn call(&self, call: &Call) {
        self.call_or(call, || {});
    }

    /// Asks the service `call` as [`AlarmService::call`] does, and calls
    /// `refused` after where it was not taken: what shows the change
    /// ahead of the service's word shows what the service holds again.
    pub fn call_or(&self, call: &Call, refused: impl FnOnce() + 'static) {
        self.asked(call, |_| {}, refused);
    }

    /// Asks the service `call`, and hands its answer to `then`, or calls
    /// `otherwise` where there is none.
    fn asked(
        &self,
        call: &Call,
        then: impl FnOnce(Message) + 'static,
        otherwise: impl FnOnce() + 'static,
    ) {
        let change = *call != Call::Get;
        let method = call.method();
        let asked = self
            .inner
            .connection
            .clone()
            .ok_or(Unasked::Unreached)
            .and_then(|connection| Ok((connection, call.message(&self.inner.name)?)));
        let (connection, message) = match asked {
            Ok(asked) => asked,
            Err(error) => {
                self.failed(
                    change,
                    &format!(
                        "{method} could not be asked: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
                otherwise();
                return;
            }
        };
        let weak = Rc::downgrade(&self.inner);
        glib::spawn_future_local(async move {
            // No deadline of the client's own: the bus's, as GDBus's default.
            match carried::call(&connection, &message, PATIENCE).await {
                Ok(answer) => then(answer),
                Err(error) => {
                    // The service's error by its D-Bus name, its text
                    // withheld: what is kept is said in the journal
                    // (CONTRIBUTING §12d).
                    Self::failed_for(
                        &weak,
                        change,
                        &format!(
                            "the alarm service did not take {method}: {}",
                            atomos_desktop_kit::journal::said(&error)
                        ),
                    );
                    otherwise();
                }
            }
        });
    }

    /// A call failed: said and kept, and where it asked for a change,
    /// told to those who say so to a person.
    fn failed(&self, change: bool, why: &str) {
        crate::journal::alarm_service_unreached(
            &mut atomos_journal::Process,
            Priority::Warning,
            why,
        );
        self.inner.failure.replace(Some(why.to_owned()));
        if change {
            let refused: Vec<Refused> = self.inner.refused.borrow().clone();
            for listener in refused {
                listener();
            }
        }
    }

    /// Calls `then` with the client whenever the records change.
    pub fn connect_changed(&self, then: impl Fn(&Self) + 'static) {
        self.inner.listeners.borrow_mut().push(Rc::new(then));
    }

    /// Calls `then` whenever a change asked for was not made: the service
    /// refused it, or could not be reached.
    pub fn connect_refused(&self, then: impl Fn() + 'static) {
        self.inner.refused.borrow_mut().push(Rc::new(then));
    }

    /// The alarms' records, as the service last said them.
    #[must_use]
    pub fn alarms(&self) -> Vec<Record> {
        self.inner.alarms.borrow().clone()
    }

    /// The timers' records, as the service last said them.
    #[must_use]
    pub fn timers(&self) -> Vec<Record> {
        self.inner.timers.borrow().clone()
    }

    /// Whether the service has answered once.
    #[must_use]
    pub fn is_read(&self) -> bool {
        self.inner.read.get()
    }

    /// The last call that failed, and why.
    #[must_use]
    pub fn failure(&self) -> Option<String> {
        self.inner.failure.borrow().clone()
    }

    /// Now, on both of `clock`'s clocks, in this boot -- of no boot before
    /// its identity is read, so that a timer is counted by the wall clock
    /// until then; none where the kernel would not say the time since boot
    /// ([`Clock::boot`]).
    #[must_use]
    pub fn moment(&self, clock: &Clock) -> Option<Moment> {
        Some(Moment {
            boot: self.inner.boot.borrow().clone(),
            since_boot: clock.boot()?,
            wall: clock.timestamp(),
        })
    }
}

/// The session bus, where it could be reached; none, said to the journal,
/// where it could not.
fn reached(bus: Result<gio::DBusConnection, glib::Error>) -> Option<gio::DBusConnection> {
    bus.inspect_err(|error| {
        crate::journal::alarm_service_unreached(
            &mut atomos_journal::Process,
            Priority::Warning,
            format_args!(
                "the session bus, and with it the alarm service, could not be reached: {}",
                atomos_desktop_kit::journal::said(error)
            ),
        );
    })
    .ok()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::{Rc, Weak};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use atomos_clocks_interface::{files, interface};
    use atomos_dbus::message::Message;
    use atomos_dbus::specified;
    use atomos_dbus::value::Value;
    use atomos_desktop_kit::carried;
    use atomos_testkit::timeout::Timeout;

    use super::{AlarmService, NAME_OWNER_CHANGED, reached};

    #[test]
    fn a_bus_that_cannot_be_reached_is_none() {
        let refused = glib::Error::new(gio::IOErrorEnum::NotFound, "no session bus");
        assert!(reached(Err(refused)).is_none());
    }

    #[test]
    fn the_boot_s_identity_is_read_and_told() {
        // On a context of the test's own, which the boot's read is spawned
        // on and which the test turns until the boot is kept: the client
        // lives as long as the read, every run (the line was reached only
        // when a window test's client outlived it). The listeners are told
        // the boot once it is kept, never before: what each was told is
        // what the client held then.
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let client = AlarmService::on(None, "org.example.Absent");
                let seen = Rc::new(RefCell::new(Vec::new()));
                client.connect_changed({
                    let seen = Rc::clone(&seen);
                    move |told| seen.borrow_mut().push(told.inner.boot.borrow().clone())
                });
                let late = Arc::new(AtomicBool::new(false));
                let bound = late.clone();
                let timeout = glib::timeout_source_new(
                    Timeout::Answer.duration(),
                    None,
                    glib::Priority::DEFAULT,
                    move || {
                        // Ordering: Relaxed -- a flag that publishes no data: the loop below
                        // only stops on it, and the source runs on this thread's context.
                        bound.store(true, Ordering::Relaxed);
                        glib::ControlFlow::Break
                    },
                );
                timeout.attach(Some(&context));
                // Ordering: Relaxed -- a flag that is only polled and publishes no data; the
                // source that sets it runs on this same thread's context.
                while client.inner.boot.borrow().is_empty() && !late.load(Ordering::Relaxed) {
                    context.iteration(true);
                }
                timeout.destroy();
                let read = std::fs::read(files::BOOT_ID).expect("the boot's identity");
                let boot = files::boot(&read);
                assert_eq!(
                    Some(client.inner.boot.borrow().clone()),
                    boot,
                    "the boot was not kept within its bound"
                );
                assert_eq!(seen.borrow().last().cloned(), boot, "told once it was kept");
            })
            .expect("the context");
    }

    /// Verifies: R14.1. Technique: partition (a body of the interface's
    /// shape, one of another). Oracle: specification (decision 0138:
    /// `Changed` and `Get` say `aa{sv}aa{sv}`).
    #[test]
    fn only_a_body_of_the_interface_s_shape_is_taken() {
        // On a context of the test's own: the client's read of the boot is
        // spawned on the thread's, which no other test's thread holds.
        glib::MainContext::new()
            .with_thread_default(|| {
                let client = AlarmService::on(None, "org.example.Absent");
                client.said(&[Value::from(true)]);
                assert!(!client.is_read());
                client.said(&interface::lists(&[], &[]));
                assert!(client.is_read());
            })
            .expect("the context");
    }

    /// Verifies: R14.1. Technique: partition (the service's name come to
    /// an owner; another name's; the service's name gone from its owner; a
    /// signal that does not read). Oracle: specification (decision 0138:
    /// a service started anew is read anew).
    #[test]
    fn only_the_service_s_name_come_to_an_owner_is_read_anew() {
        // On a context of the test's own: the client's read of the boot is
        // spawned on the thread's, which no other test's thread holds.
        glib::MainContext::new()
            .with_thread_default(|| {
                let client = AlarmService::on(None, "org.example.Absent");
                client.inner.failure.replace(None);
                let weak = Rc::downgrade(&client.inner);
                let changed = |name: &str, owner: &str| {
                    Message::signal(specified::BUS_PATH, specified::BUS, NAME_OWNER_CHANGED)
                        .and_then(|signal| {
                            signal.with_body(vec![name.into(), "".into(), owner.into()])
                        })
                        .map_err(carried::Error::from)
                };
                for passed in [
                    changed("org.example.Other", ":1.2"),
                    changed("org.example.Absent", ""),
                    Err(carried::Error::Unread),
                ] {
                    AlarmService::owner_changed(&weak, passed);
                    assert_eq!(client.failure(), None);
                }
                AlarmService::owner_changed(&weak, changed("org.example.Absent", ":1.2"));
                assert!(
                    client
                        .failure()
                        .is_some_and(|failure| failure.starts_with("Get could not be asked")),
                    "{:?}",
                    client.failure()
                );
            })
            .expect("the context");
    }

    /// Verifies: R14.1. Technique: state (an answer to `Get` asked before
    /// a `Changed` taken, one asked after; a `Changed` that does not read
    /// counts for nothing). Oracle: specification (what the window shows
    /// is what the service holds, once it said so: its later word stands).
    #[test]
    fn an_answer_to_get_older_than_a_change_taken_is_passed_over() {
        // On a context of the test's own: the client's read of the boot is
        // spawned on the thread's, which no other test's thread holds.
        glib::MainContext::new()
            .with_thread_default(|| {
                let client = AlarmService::on(None, "org.example.Absent");
                let told = Rc::new(std::cell::Cell::new(0_u32));
                let counted = Rc::clone(&told);
                client.connect_changed(move |_| counted.set(counted.get() + 1));
                let weak = Rc::downgrade(&client.inner);
                let lists = interface::lists(&[], &[]);
                AlarmService::heard(&weak, &[Value::from(true)]);
                AlarmService::answered(&weak, 0, &lists);
                assert_eq!(told.get(), 1, "no change taken: the answer stands");
                AlarmService::heard(&weak, &lists);
                assert_eq!(told.get(), 2);
                AlarmService::answered(&weak, 0, &lists);
                assert_eq!(told.get(), 2, "asked before the change: passed over");
                AlarmService::answered(&weak, 1, &lists);
                assert_eq!(told.get(), 3, "asked after it: taken");
            })
            .expect("the context");
    }

    #[test]
    fn a_client_gone_hears_nothing_and_asks_nothing() {
        let gone = Weak::new();
        AlarmService::heard(&gone, &[]);
        AlarmService::answered(&gone, 0, &[]);
        AlarmService::owner_changed(&gone, Err(carried::Error::Unread));
        AlarmService::failed_for(&gone, true, "nothing to say it to");
        AlarmService::booted(&gone, Some("a boot".to_owned()));
    }
}
