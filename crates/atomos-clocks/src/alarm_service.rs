// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Clocks' side of the alarm service (decision 0138): the alarms and
//! timers are the service's, which keeps them, rings them and wakes the
//! machine for them while Clocks is closed; Clocks shows them and asks for
//! every change.
//!
//! The client asks the service on the session bus by its name, which the
//! bus starts the service for where it is not running (D-Bus activation).
//! It holds the latest records the service said -- answering `Get`, or in
//! its `Changed` signal, which says them all after every change -- and asks
//! `Get` again whenever the name gets an owner, so that a service started
//! anew is read anew. Every change is asked and none made here: what the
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

use atomos_clocks_interface::interface::{self, Call};
use atomos_clocks_interface::{files, records};
use atomos_clocks_model::moment::Moment;
use atomos_clocks_model::record::Record;
use atomos_journal::Priority;
use gio::prelude::*;

use crate::clock::Clock;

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
    /// The watch on the name.
    watch: RefCell<Option<gio::WatcherId>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(watch) = self.watch.take() {
            gio::bus_unwatch_name(watch);
        }
    }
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
                listeners: RefCell::default(),
                refused: RefCell::default(),
                boot: RefCell::default(),
                failure: RefCell::default(),
                subscription: RefCell::default(),
                watch: RefCell::default(),
            }),
        };
        client.follow();
        client.read_boot();
        client
    }

    /// Subscribes to `Changed` and watches the name, then asks `Get`.
    fn follow(&self) {
        let Some(connection) = &self.inner.connection else {
            self.failed(
                false,
                "the alarm service could not be read: the session bus could not be reached",
            );
            return;
        };
        let weak = Rc::downgrade(&self.inner);
        let subscription = connection.subscribe_to_signal(
            Some(&self.inner.name),
            Some(interface::INTERFACE.word()),
            Some(interface::CHANGED),
            Some(interface::PATH),
            None,
            gio::DBusSignalFlags::NONE,
            move |signal| Self::heard(&weak, signal.parameters),
        );
        self.inner.subscription.replace(Some(subscription));
        let weak = Rc::downgrade(&self.inner);
        let watch = gio::bus_watch_name_on_connection(
            connection,
            &self.inner.name,
            gio::BusNameWatcherFlags::NONE,
            move |_, _, _| Self::reread(&weak),
            |_, _| {},
        );
        self.inner.watch.replace(Some(watch));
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
        self.asked(&Call::Get, move |answer| Self::heard(&weak, &answer), || {});
    }

    /// What the service said, to a client that may be gone since it
    /// asked: taken where it is not.
    fn heard(client: &Weak<Inner>, parameters: &glib::Variant) {
        if let Some(inner) = client.upgrade() {
            Self { inner }.said(parameters);
        }
    }

    /// The service's name has a new owner: a client that is not gone reads
    /// it anew.
    fn reread(client: &Weak<Inner>) {
        if let Some(inner) = client.upgrade() {
            Self { inner }.get();
        }
    }

    /// A call failed, for a client that may be gone since it asked: said
    /// where it is not.
    fn failed_for(client: &Weak<Inner>, change: bool, why: &str) {
        if let Some(inner) = client.upgrade() {
            Self { inner }.failed(change, why);
        }
    }

    /// Takes what the service said, an `(aa{sv}aa{sv})`, and tells the
    /// listeners.
    fn said(&self, parameters: &glib::Variant) {
        if parameters.type_().as_str() != "(aa{sv}aa{sv})" {
            return;
        }
        self.inner
            .alarms
            .replace(records::read(&parameters.child_value(0)));
        self.inner
            .timers
            .replace(records::read(&parameters.child_value(1)));
        self.inner.read.set(true);
        self.told();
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
        then: impl FnOnce(glib::Variant) + 'static,
        otherwise: impl FnOnce() + 'static,
    ) {
        let change = *call != Call::Get;
        let Some(connection) = &self.inner.connection else {
            self.failed(
                change,
                &format!(
                    "{} could not be asked: the session bus could not be reached",
                    call.method()
                ),
            );
            otherwise();
            return;
        };
        let weak = Rc::downgrade(&self.inner);
        let method = call.method();
        connection.call(
            Some(&self.inner.name),
            interface::PATH,
            interface::INTERFACE.word(),
            method,
            Some(&call.parameters()),
            None,
            gio::DBusCallFlags::NONE,
            -1,
            gio::Cancellable::NONE,
            move |answer| match answer {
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
            },
        );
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

    use atomos_clocks_interface::files;
    use atomos_testkit::timeout::Timeout;
    use gio::prelude::*;

    use super::{AlarmService, reached};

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

    #[test]
    fn a_client_gone_hears_nothing_and_asks_nothing() {
        let gone = Weak::new();
        AlarmService::heard(&gone, &().to_variant());
        AlarmService::reread(&gone);
        AlarmService::failed_for(&gone, true, "nothing to say it to");
        AlarmService::booted(&gone, Some("a boot".to_owned()));
    }
}
