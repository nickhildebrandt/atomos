// SPDX-License-Identifier: GPL-3.0-or-later

//! The service as a `GApplication` of the session bus (decision 0138):
//! named `de.ts13.atomos.Clocks.Alarms`, started by the bus or with the
//! session, serving its interface ([`atomos_clocks_interface::interface`]) from the moment
//! it holds its name, held while anything is pending or rings, and gone
//! [`IDLE`] after nothing is.
//!
//! It is the application its notifications come from, so their buttons
//! are its actions -- `stop-alarm` and `snooze-alarm`, each taking the
//! alarm's identifier -- which the notification server calls on it, and
//! which starts it where it is not running.

mod imp;

use std::path::PathBuf;
use std::rc::Rc;

use atomos_clocks_interface::interface::{self, Call};
use atomos_journal::Priority;
use gio::prelude::*;
use glib::subclass::prelude::*;

use crate::bell::{Bell, Sink};
use crate::clocks::Clocks;
use crate::engine::{self, Engine, Outside};
use crate::journal;
use crate::wake::Waker;

/// How long the service stays once nothing is pending or rings, in
/// milliseconds: long enough that a client's next call finds it, short
/// enough that it holds nothing for long.
pub const IDLE: u32 = 10_000;

/// How a service is set up.
#[derive(Debug)]
pub struct Setup {
    /// Its clocks.
    pub clocks: Clocks,
    /// Where its bell is heard.
    pub sink: Sink,
    /// The broker's socket the wake is asked at; none asks for none.
    pub wake: Option<PathBuf>,
    /// The file it keeps the schedule in; none keeps it nowhere.
    pub file: Option<PathBuf>,
}

glib::wrapper! {
    /// The alarm service.
    pub struct Service(ObjectSubclass<imp::Service>)
        @extends gio::Application,
        @implements gio::ActionGroup, gio::ActionMap;
}

impl Service {
    /// The service of `id` -- [`interface::NAME`], or a test's own -- set
    /// up as `setup` says.
    #[must_use]
    pub fn new(id: &str, setup: Setup) -> Self {
        let service: Self = glib::Object::builder()
            .property("application-id", id)
            .property("flags", gio::ApplicationFlags::IS_SERVICE)
            .build();
        service.set_inactivity_timeout(IDLE);
        service.imp().setup.replace(Some(setup));
        service
    }

    /// Whether the service failed to start: its engine could not read
    /// what was kept, and it quit rather than write over it.
    #[must_use]
    pub fn has_failed(&self) -> bool {
        self.imp().failed.get()
    }

    /// What the service does, once started.
    #[must_use]
    pub fn engine(&self) -> Option<Rc<Engine>> {
        self.imp().engine.get().cloned()
    }

    /// Started: the engine starts on the setup, and the notifications'
    /// actions are added.
    fn started(&self) {
        let imp = self.imp();
        let Some(setup) = imp.setup.take() else {
            return;
        };
        let waker = setup.wake.as_deref().map(Waker::new);
        let outside = Box::new(Reached {
            service: self.downgrade(),
        });
        let engine = match Engine::started(
            setup.clocks,
            Rc::new(Bell::new(setup.sink)),
            waker,
            setup.file,
            outside,
        ) {
            Ok(engine) => engine,
            Err(error) => {
                journal::failed(Priority::Error, "the service could not start", &error);
                imp.failed.set(true);
                self.quit();
                return;
            }
        };
        let _ = imp.engine.set(engine);
        for (name, call) in [
            (engine::STOP_ACTION, Call::StopAlarm as fn(String) -> Call),
            (engine::SNOOZE_ACTION, Call::SnoozeAlarm),
        ] {
            let action = gio::SimpleAction::new(name, Some(glib::VariantTy::STRING));
            let service = self.downgrade();
            action.connect_activate(move |_, parameter| {
                let (Some(service), Some(id)) =
                    (service.upgrade(), parameter.and_then(glib::Variant::str))
                else {
                    return;
                };
                if let Err((_, why)) = service.called(call(id.to_owned())) {
                    journal::say(
                        Priority::Warning,
                        &format!("a notification's button could not be carried out: {why}"),
                    );
                }
            });
            self.add_action(&action);
        }
    }

    /// Stopped: the clocks are no longer watched.
    fn stopped(&self) {
        if let Some(engine) = self.engine() {
            engine.clocks().stop();
        }
        self.imp().held.replace(None);
    }

    /// Serves the interface on `connection`.
    fn served(&self, connection: &gio::DBusConnection) -> Result<(), glib::Error> {
        let info = interface::info()?;
        // Held by the registration, which the service withdraws as it shuts
        // down: the service outlives every call the bus hands it.
        let service = self.clone();
        let registration = connection
            .register_object(interface::PATH, &info)
            .typed_method_call::<Call>()
            .invoke(move |_, _, call, invocation| match service.called(call) {
                Ok(answer) => invocation.return_value(answer.as_ref()),
                Err((refusal, why)) => invocation.return_dbus_error(refusal.word(), &why),
            })
            .build()?;
        let imp = self.imp();
        imp.connection.replace(Some(connection.clone()));
        imp.registration.replace(Some(registration));
        Ok(())
    }

    /// Carries out a call: a client's or a notification's. The service is
    /// held for its length, so that its idle time starts again after it.
    ///
    /// # Errors
    ///
    /// The engine's refusal ([`Engine::call`]), or
    /// [`interface::Refusal::Failed`] before the service started.
    pub fn called(
        &self,
        call: Call,
    ) -> Result<Option<glib::Variant>, (interface::Refusal, String)> {
        let _held = self.hold();
        let engine = self.engine().ok_or_else(|| {
            (
                interface::Refusal::Failed,
                "the service has not started".to_owned(),
            )
        })?;
        engine.call(call)
    }
}

/// What the engine reaches outside: the service's notifications, its
/// signal and its hold.
struct Reached {
    /// The service.
    service: glib::WeakRef<Service>,
}

impl Outside for Reached {
    fn notify(&self, id: &str, notification: &gio::Notification) {
        if let Some(service) = self.service.upgrade() {
            service.send_notification(Some(id), notification);
        }
    }

    fn withdraw(&self, id: &str) {
        if let Some(service) = self.service.upgrade() {
            service.withdraw_notification(id);
        }
    }

    fn changed(&self, alarms: &glib::Variant, timers: &glib::Variant) {
        let Some(service) = self.service.upgrade() else {
            return;
        };
        let Some(connection) = service.imp().connection.borrow().clone() else {
            return;
        };
        let parameters = glib::Variant::tuple_from_iter([alarms.clone(), timers.clone()]);
        journal::failed_if(
            connection.emit_signal(
                None,
                interface::PATH,
                interface::INTERFACE,
                interface::CHANGED,
                Some(&parameters),
            ),
            Priority::Warning,
            "the change could not be said",
        );
    }

    fn hold(&self, held: bool) {
        if let Some(service) = self.service.upgrade() {
            let guard = held.then(|| service.hold());
            service.imp().held.replace(guard);
        }
    }
}
