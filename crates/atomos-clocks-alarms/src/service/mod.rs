// SPDX-License-Identifier: GPL-3.0-or-later

//! The service as a `GApplication` of the session bus (decision 0138):
//! named `de.ts13.atomos.Clocks.Alarms`, started by the bus or with the
//! session, serving its interface ([`atomos_clocks_interface::interface`]) from the moment
//! it holds its name, held while anything is pending or rings or a paused
//! timer stands in the shell's top bar, and gone [`IDLE`] after nothing
//! is.
//!
//! It is the application its notifications come from, so their buttons
//! are its actions -- `stop-alarm` and `snooze-alarm`, each taking the
//! alarm's identifier -- which the notification server calls on it, and
//! which starts it where it is not running.
//!
//! It is the shell's provider of live items too (decision 0262): every
//! timer that runs or is paused and every alarm that rings, served at the
//! application's object path as `de.ts13.atomos.DesktopShell.LiveItems1` and said
//! again after every change ([`crate::live`]); their buttons are its
//! actions as well, the timers' `pause-timer`, `start-timer` and
//! `reset-timer` among them.
//!
//! **What stands in for the notification server** (the atomos Desktop's
//! notification daemon, `atomos-notifications`, is built; its unit in the
//! person's session is not built until roadmap M22.382, the block
//! sessioncompose, so no notification server runs there): an alarm's
//! notification offers the person the only Stop and Snooze there is while
//! the Clocks are closed. Where no notification server owns
//! [`freedesktop::NAME`] on the bus as an alarm rings, the service opens the
//! Clocks for it -- `Activate` of their `org.freedesktop.Application`,
//! which the bus starts them for where they are not running -- whose
//! ringing page has both. A timer's notification asks nothing of the
//! person and opens nothing. The stand-in goes when M22.382 lands.

mod carried;
mod imp;

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use atomos_clocks_interface::interface::{self, Call};
use atomos_clocks_model::record::Record;
use atomos_dbus::description::{Interface as Described, Method, Property};
use atomos_dbus::message::Message;
use atomos_dbus::served::{Failure, Implementation, Outcome};
use atomos_dbus::specified::INVALID_ARGS;
use atomos_dbus::value::Value;
use atomos_gstreamer::said;
use atomos_journal::message::clocks_alarms::{
    ALARMS_ACTION_NOT_CARRIED_OUT, ALARMS_BUS_NOT_TOLD, ALARMS_CLOCKS_NOT_OPENED,
    ALARMS_CLOCKS_OPENED,
};
use atomos_journal::{Journal, Priority};
use atomos_notifications_interface::freedesktop;
use atomos_shell_interface::interface::Interface;
use atomos_shell_interface::serving::List;
use gio::prelude::*;
use glib::subclass::prelude::*;

use crate::bell::{Bell, Sink};
use crate::clocks::Clocks;
use crate::engine::{self, Engine, Outside};
use crate::live;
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
                crate::journal::not_started(
                    &mut atomos_journal::Process,
                    format_args!("the service could not start: {}", said(&error)),
                );
                imp.failed.set(true);
                self.quit();
                return;
            }
        };
        let _ = imp.engine.set(engine);
        self.lived();
        for (button, call) in [
            (engine::STOP_ACTION, Call::StopAlarm as fn(String) -> Call),
            (engine::SNOOZE_ACTION, Call::SnoozeAlarm),
            (live::PAUSE_ACTION, Call::PauseTimer),
            (live::START_ACTION, Call::StartTimer),
            (live::RESET_ACTION, Call::ResetTimer),
        ] {
            let action = gio::SimpleAction::new(button, Some(glib::VariantTy::STRING));
            let service = self.downgrade();
            action.connect_activate(move |_, parameter| {
                let (Some(service), Some(id)) =
                    (service.upgrade(), parameter.and_then(glib::Variant::str))
                else {
                    return;
                };
                if let Err((_, why)) = service.called(call(id.to_owned())) {
                    atomos_journal::say(
                        Priority::Warning,
                        &ALARMS_ACTION_NOT_CARRIED_OUT,
                        format_args!(
                            "a button of a notification or a live item, {button} for {id}, \
                             could not be carried out: {why}"
                        ),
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

    /// Serves the interface on `connection`, and the live items at the
    /// application's own `object_path`, where its
    /// `org.freedesktop.Application` is (decision 0262).
    fn served(
        &self,
        connection: &gio::DBusConnection,
        object_path: &str,
    ) -> Result<(), glib::Error> {
        let alarms = Rc::new(interface::object().map_err(carried::failed)?);
        // Held weakly by the registration, which the service withdraws as it
        // shuts down.
        let registration = carried::serve(
            connection,
            interface::PATH,
            alarms,
            Rc::new(RefCell::new(Alarms {
                service: self.downgrade(),
            })),
        )?;
        let list = Rc::new(RefCell::new(List::new(Interface::LiveItems, object_path)));
        let live = carried::serve(
            connection,
            object_path,
            Rc::new(Interface::LiveItems.object().map_err(carried::failed)?),
            list.clone(),
        )?;
        let imp = self.imp();
        imp.connection.replace(Some(connection.clone()));
        imp.registration.replace(Some(registration));
        imp.live.replace(Some((live, list)));
        Ok(())
    }

    /// Says the live items anew, from the schedule as it is: where the
    /// engine has started and the items are served.
    fn lived(&self) {
        let imp = self.imp();
        let list = imp.live.borrow().as_ref().map(|(_, list)| Rc::clone(list));
        let (Some(engine), Some(connection), Some(list)) =
            (self.engine(), imp.connection.borrow().clone(), list)
        else {
            return;
        };
        // A list unchanged says nothing; one that could not be written is
        // said as one that could not be sent.
        let changed = list.borrow_mut().set(live::items(&engine.schedule()));
        let sent = changed
            .map_err(carried::failed)
            .and_then(|list| list.map_or(Ok(()), |signal| carried::send(&connection, &signal)));
        told(
            &mut atomos_journal::Process,
            sent,
            "the live items could not be said",
        );
    }

    /// Opens the Clocks for a ringing alarm where no notification server
    /// runs to show its notification: the stand-in for the notification
    /// daemon's unit in the session (M22.382). Asked of the bus and
    /// answered without waiting.
    fn answerable(&self) {
        if let Some(connection) = self.imp().connection.borrow().clone() {
            let asking = connection.clone();
            connection.call(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "NameHasOwner",
                Some(&(freedesktop::NAME.word(),).to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                -1,
                gio::Cancellable::NONE,
                move |answer| {
                    // Anything but "it has one" -- none, or no answer -- opens
                    // them: an alarm no one can answer is worse than a window
                    // that opens. What the activation meets is said.
                    let served =
                        answer.ok().and_then(|answer| answer.get::<(bool,)>()) == Some((true,));
                    if !served {
                        clocks_opened(&asking);
                    }
                },
            );
        }
    }

    /// Carries out a call: a client's or a notification's. The service is
    /// held for its length, so that its idle time starts again after it.
    ///
    /// # Errors
    ///
    /// The engine's refusal ([`Engine::call`]), or
    /// [`interface::Refusal::Failed`] before the service started.
    pub fn called(&self, call: Call) -> Result<Option<Vec<Value>>, (interface::Refusal, String)> {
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

/// The alarms' interface as the service serves it: each call read by its
/// one description and carried out ([`Service::called`]); a call of other
/// arguments refused as `InvalidArgs`.
struct Alarms {
    /// The service.
    service: glib::WeakRef<Service>,
}

impl Implementation for Alarms {
    fn call(&mut self, _: &'static Described, method: &'static Method, call: &Message) -> Outcome {
        let read = match Call::read(method, call.body().unwrap_or_default()) {
            Ok(read) => read,
            Err(mistyped) => {
                return Outcome::Failed(Failure::new(INVALID_ARGS, mistyped.to_string()));
            }
        };
        let Some(service) = self.service.upgrade() else {
            return Outcome::Failed(
                interface::Refusal::Failed.failure("the service has shut down"),
            );
        };
        match service.called(read) {
            Ok(answer) => Outcome::Returned(answer.unwrap_or_default()),
            Err((refusal, why)) => Outcome::Failed(refusal.failure(why)),
        }
    }

    /// The interface has no property: never asked.
    fn property(&self, _: &'static Described, _: &'static Property) -> Value {
        Value::from(false)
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

    fn rings(&self, id: &str, notification: &gio::Notification) {
        if let Some(service) = self.service.upgrade() {
            service.send_notification(Some(id), notification);
            service.answerable();
        }
    }

    fn withdraw(&self, id: &str) {
        if let Some(service) = self.service.upgrade() {
            service.withdraw_notification(id);
        }
    }

    fn changed(&self, alarms: &[Record], timers: &[Record]) {
        let Some(service) = self.service.upgrade() else {
            return;
        };
        service.lived();
        let Some(connection) = service.imp().connection.borrow().clone() else {
            return;
        };
        let sent = interface::changed(alarms, timers)
            .map_err(carried::failed)
            .and_then(|signal| carried::send(&connection, &signal));
        told(
            &mut atomos_journal::Process,
            sent,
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

/// The Clocks activated on `connection` -- started by the bus where they
/// do not run -- for the ringing alarm, which their window shows on its
/// ringing page; said to the journal either way.
fn clocks_opened(connection: &gio::DBusConnection) {
    atomos_journal::say(
        Priority::Info,
        &ALARMS_CLOCKS_OPENED,
        format_args!(
            "no notification server answers for {}: the Clocks are opened for the ringing \
             alarm",
            freedesktop::NAME
        ),
    );
    // As every launcher asks an app (decision 0239), with no token: no
    // person's input started it.
    let connection = connection.clone();
    glib::spawn_future_local(async move {
        let answer = atomos_activation::ask_on(
            &connection,
            interface::CLOCKS.word(),
            atomos_activation::Request::Activate,
            None,
        )
        .await;
        unopened(&mut atomos_journal::Process, answer);
    });
}

/// Says in `journal` that the session bus was not told a change, after
/// `what`, where `result` is a failure: one the service only reports,
/// which no test makes on a working bus.
#[track_caller]
fn told<T, E: std::error::Error + 'static>(
    journal: &mut dyn Journal,
    result: Result<T, E>,
    what: &str,
) {
    if let Err(error) = result {
        journal.say(
            Priority::Warning,
            &ALARMS_BUS_NOT_TOLD,
            format_args!("{what}: {}", said(&error)),
        );
    }
}

/// Says in `journal` that the Clocks could not be opened for the ringing
/// alarm, where `answer` is a failure.
fn unopened(journal: &mut dyn Journal, answer: Result<(), glib::Error>) {
    if let Err(error) = answer {
        journal.say(
            Priority::Warning,
            &ALARMS_CLOCKS_NOT_OPENED,
            format_args!(
                "the Clocks could not be opened for the ringing alarm: {}",
                said(&error)
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use atomos_clocks_interface::interface;
    use atomos_dbus::description::{Access, Property};
    use atomos_dbus::message::Message;
    use atomos_dbus::served::{Implementation, Outcome};
    use atomos_dbus::specified::INVALID_ARGS;
    use atomos_dbus::value::Value;
    use atomos_error::said;
    use atomos_journal::Recording;
    use atomos_journal::message::clocks_alarms::{ALARMS_BUS_NOT_TOLD, ALARMS_CLOCKS_NOT_OPENED};

    use super::{Alarms, told, unopened};

    /// Equivalence: what the bus was told says nothing; what it was not
    /// told is said with what it was and why, as an instance of its
    /// message.
    #[test]
    fn what_the_bus_was_not_told_is_said() {
        let mut journal = Recording::default();
        told(
            &mut journal,
            Ok::<bool, glib::Error>(true),
            "the live items",
        );
        assert_eq!(journal.said(), Vec::<&str>::new());
        let closed = glib::Error::new(gio::IOErrorEnum::Closed, "The connection is closed");
        told(&mut journal, Err::<(), _>(closed), "the live items");
        assert_eq!(journal.said(), [ALARMS_BUS_NOT_TOLD.id]);
        // GLib's text is withheld, its code said (REQ-SEC-250).
        assert_eq!(
            journal.entries[0].text,
            "the live items: G_IO_ERROR_CLOSED (its text withheld)"
        );
    }

    /// Equivalence: the Clocks opened say nothing more; the Clocks not
    /// opened are said with why.
    #[test]
    fn clocks_not_opened_for_the_ringing_alarm_are_said() {
        let mut journal = Recording::default();
        unopened(&mut journal, Ok(()));
        assert_eq!(journal.said(), Vec::<&str>::new());
        let unknown = glib::Error::new(gio::DBusError::ServiceUnknown, "no Clocks");
        unopened(&mut journal, Err(unknown));
        assert_eq!(journal.said(), [ALARMS_CLOCKS_NOT_OPENED.id]);
        // GLib's text is withheld, its code said (REQ-SEC-250).
        assert_eq!(
            journal.entries[0].text,
            "the Clocks could not be opened for the ringing alarm: \
             G_DBUS_ERROR_SERVICE_UNKNOWN (its text withheld)"
        );
    }

    /// Equivalence: a call of other arguments is refused as `InvalidArgs`,
    /// one the service has shut down under as the interface's `Failed`;
    /// the interface has no property, and one asked all the same is
    /// answered with none of the service's.
    #[test]
    fn a_call_of_other_arguments_or_after_the_shutdown_is_refused() {
        const NONE: Property = Property::new("None", "b", Access::Read);
        let mut alarms = Alarms {
            service: glib::WeakRef::new(),
        };
        let remove = interface::DESCRIPTION
            .method("RemoveAlarm")
            .unwrap_or_else(|| panic!("RemoveAlarm"));
        let called = |body: Vec<Value>| {
            Message::method_call(interface::PATH, "RemoveAlarm")
                .and_then(|call| call.with_body(body))
                .unwrap_or_else(|error| panic!("{}", said(&error)))
        };
        let Outcome::Failed(mistyped) = alarms.call(
            &interface::DESCRIPTION,
            remove,
            &called(vec![Value::Int32(7)]),
        ) else {
            panic!("a call of other arguments was carried out");
        };
        assert_eq!(mistyped.name(), INVALID_ARGS);
        let Outcome::Failed(gone) = alarms.call(
            &interface::DESCRIPTION,
            remove,
            &called(vec![Value::from("alarm-1")]),
        ) else {
            panic!("a call after the shutdown was carried out");
        };
        assert_eq!(gone.name(), interface::Refusal::Failed.name());
        assert_eq!(
            alarms.property(&interface::DESCRIPTION, &NONE),
            Value::from(false)
        );
    }
}
