// SPDX-License-Identifier: GPL-3.0-or-later

//! The agent on the system bus: registered as its session's agent, serving
//! polkit's `AuthenticationAgent` interface, one dialog at a time.
//!
//! **Who is answered.** A call is carried out only for polkitd: its sender
//! must be the connection that took the agent's registration and owns
//! `org.freedesktop.PolicyKit1` at the time of the call, and that
//! connection's user the account polkitd runs as ([`Settings::authority`],
//! `polkitd`, named in the account database). Anything else is refused with
//! polkit's `Failed` before its request is judged. The system bus's policy
//! lets nobody else call the agent; this is the agent's own word on it,
//! which holds whatever a policy says.
//!
//! **polkitd restarted.** Followed on the bus ([`Agent::follow`]), as
//! polkit's own agent library follows it: where polkitd leaves the bus,
//! every request ends, withdrawn, and where it comes back, the agent
//! registers with it again.
//!
//! **What is shown.** A request is judged by the model -- bounded, with a
//! cookie the helper can be given and a user to authenticate as -- and its
//! subject placed in the agent's session ([`crate::session`]); the users
//! offered are named from the account database, and one none of which is
//! named is refused. GNOME Shell shows one request at a time, and so does
//! the agent: the rest wait in the order they came, [`WAITING_LIMIT`] at
//! most.
//!
//! **How it is answered.** `BeginAuthentication` is answered when its
//! dialog ends: with nothing where the helper authenticated the person --
//! polkitd heard that from the helper, never from the agent -- and with
//! polkit's `Cancelled` where the person dismissed it or polkitd withdrew
//! it. `CancelAuthentication` ends the dialog of its cookie, or takes the
//! request out of the queue.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::rc::Rc;

use atomos_journal::Priority;
use atomos_journal::message::polkit_agent::{
    POLKIT_AGENT_AUTHENTICATION_ASKED, POLKIT_AGENT_AUTHENTICATION_ENDED,
    POLKIT_AGENT_AUTHORITY_LEFT, POLKIT_AGENT_CALLER_REFUSED, POLKIT_AGENT_REGISTERED,
    POLKIT_AGENT_REQUEST_REFUSED,
};
use atomos_polkit_agent_model::accounts::{self, Identity};
use atomos_polkit_agent_model::conversation::Outcome;
use atomos_polkit_agent_model::request::Request;
use atomos_user_database::Database;
use gio::prelude::*;

use crate::authentication::{Authentication, Journal};
use crate::fault;
use crate::interface::{self, Begin, Call};
use crate::session::{Places, Session};

/// The most requests that wait for their dialog: one more is refused. A
/// person answers one dialog at a time; a queue longer than this is a
/// flood, which would otherwise hold the agent's memory without bound.
pub const WAITING_LIMIT: usize = 16;

/// What the agent is set up with.
#[derive(Clone)]
pub struct Settings {
    /// The account polkitd runs as: `polkitd` on a machine.
    pub authority: String,
    /// The helper's socket.
    pub helper: PathBuf,
    /// Where processes and sessions are read.
    pub places: Places,
    /// The user database.
    pub accounts: Database,
    /// The locale polkitd translates the messages it sends in.
    pub locale: String,
    /// Where the agent says what happened.
    pub journal: Journal,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Settings")
            .field("authority", &self.authority)
            .field("helper", &self.helper)
            .field("places", &self.places)
            .field("accounts", &self.accounts)
            .field("locale", &self.locale)
            .finish_non_exhaustive()
    }
}

/// Why the agent could not register or unregister.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The interface could not be served.
    #[error("the agent's interface could not be served on the system bus")]
    Unserved(#[source] std::io::Error),
    /// The registration's arguments could not be made.
    #[error("the agent's registration could not be written")]
    Unwritten(#[source] std::io::Error),
    /// polkitd refused or did not answer.
    #[error("polkitd did not take the agent's registration")]
    Refused(#[source] std::io::Error),
}

/// The agent.
#[derive(Clone)]
pub struct Agent {
    inner: Rc<Inner>,
}

impl std::fmt::Debug for Agent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Agent")
            .field("session", &self.inner.session)
            .finish_non_exhaustive()
    }
}

/// A request that waits for its dialog.
struct Waiting {
    request: Request,
    identities: Vec<Identity>,
    invocation: gio::DBusMethodInvocation,
}

/// The agent's state.
struct Inner {
    connection: gio::DBusConnection,
    session: Session,
    settings: Settings,
    registration: RefCell<Option<gio::RegistrationId>>,
    /// The connection that took the registration: polkitd's, now.
    registered_with: RefCell<Option<String>>,
    /// The watch of polkitd's name.
    watcher: RefCell<Option<gio::WatcherId>>,
    waiting: RefCell<VecDeque<Waiting>>,
    shown: RefCell<Option<Authentication>>,
}

impl Agent {
    /// The agent of `session`, on `connection` to the system bus.
    #[must_use]
    pub fn new(connection: gio::DBusConnection, session: Session, settings: Settings) -> Self {
        Self {
            inner: Rc::new(Inner {
                connection,
                session,
                settings,
                registration: RefCell::new(None),
                registered_with: RefCell::new(None),
                watcher: RefCell::new(None),
                waiting: RefCell::new(VecDeque::new()),
                shown: RefCell::new(None),
            }),
        }
    }

    /// Serves the interface, and registers with polkitd as the session's
    /// agent.
    ///
    /// # Errors
    ///
    /// [`Error`] where the interface cannot be served, or polkitd does not
    /// take the registration; the interface is then no longer served.
    pub async fn register(&self) -> Result<(), Error> {
        let info = interface::info().map_err(|error| Error::Unserved(fault::from_glib(&error)))?;
        let registration = self
            .inner
            .connection
            .register_object(interface::PATH, &info)
            .typed_method_call::<Call>()
            .invoke(glib::clone!(
                #[weak(rename_to = inner)]
                self.inner,
                move |_, sender, call, invocation| {
                    let sender = sender.map(str::to_owned);
                    glib::MainContext::default()
                        .spawn_local(async move { inner.called(sender, call, invocation).await });
                }
            ))
            .build()
            .map_err(|error| Error::Unserved(fault::from_glib(&error)))?;
        self.inner.registration.replace(Some(registration));
        let registered = async {
            let arguments =
                interface::registration(self.inner.session.id(), &self.inner.settings.locale)
                    .map_err(fault::unbuilt)
                    .map_err(Error::Unwritten)?;
            self.inner
                .authority("RegisterAuthenticationAgent", arguments)
                .await
        }
        .await;
        match registered {
            Ok(polkitd) => {
                self.inner.registered_with.replace(Some(polkitd));
                self.inner.settings.journal.borrow_mut().say(
                    Priority::Info,
                    &POLKIT_AGENT_REGISTERED,
                    format_args!(
                        "the polkit agent of session {} is registered",
                        self.inner.session.id()
                    ),
                );
                Ok(())
            }
            Err(error) => {
                self.inner.withdrawn();
                Err(error)
            }
        }
    }

    /// Follows polkitd on the bus: where it leaves, every request ends,
    /// withdrawn; where another polkitd takes its name, the agent registers
    /// with it, and `lost` is told where that one refuses.
    pub fn follow(&self, lost: impl Fn(Error) + 'static) {
        let lost: Rc<dyn Fn(Error)> = Rc::new(lost);
        let watcher = gio::bus_watch_name_on_connection(
            &self.inner.connection,
            interface::AUTHORITY,
            gio::BusNameWatcherFlags::NONE,
            glib::clone!(
                #[weak(rename_to = inner)]
                self.inner,
                move |_, _, owner| inner.appeared(owner, lost.clone())
            ),
            glib::clone!(
                #[weak(rename_to = inner)]
                self.inner,
                move |_, _| inner.vanished()
            ),
        );
        if let Some(earlier) = self.inner.watcher.replace(Some(watcher)) {
            gio::bus_unwatch_name(earlier);
        }
    }

    /// Unregisters with polkitd and no longer serves the interface: every
    /// dialog ends, its request answered as withdrawn.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where polkitd refuses or does not answer; the
    /// interface is no longer served all the same.
    pub async fn unregister(&self) -> Result<(), Error> {
        if let Some(watcher) = self.inner.watcher.take() {
            gio::bus_unwatch_name(watcher);
        }
        self.inner.registered_with.take();
        let unregistered = async {
            let arguments = interface::unregistration(self.inner.session.id())
                .map_err(fault::unbuilt)
                .map_err(Error::Unwritten)?;
            self.inner
                .authority("UnregisterAuthenticationAgent", arguments)
                .await
                .map(drop)
        }
        .await;
        self.inner.withdrawn();
        unregistered
    }

    /// The authentication whose dialog is shown.
    #[must_use]
    pub fn shown(&self) -> Option<Authentication> {
        self.inner.shown.borrow().clone()
    }

    /// How many requests wait for their dialog.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.inner.waiting.borrow().len()
    }
}

impl Inner {
    /// Calls polkitd's `member` with `arguments`: the connection that
    /// answered.
    async fn authority(&self, member: &str, arguments: glib::Variant) -> Result<String, Error> {
        let call = gio::DBusMessage::new_method_call(
            Some(interface::AUTHORITY),
            interface::AUTHORITY_PATH,
            Some(interface::AUTHORITY_INTERFACE),
            member,
        );
        call.set_body(&arguments);
        let answered = self
            .connection
            .send_message_with_reply_future(&call, gio::DBusSendMessageFlags::NONE, -1)
            .await;
        let refused = |error: glib::Error| Error::Refused(fault::from_glib(&error));
        let answer = answered.map_err(refused)?;
        atomos_desktop_kit::credentials::refused(&answer).map_err(refused)?;
        Ok(answer.sender().map_or_else(String::new, String::from))
    }

    /// polkitd's name has the owner `owner`: where it is not the one
    /// registered with, the requests of the one before end, and the agent
    /// registers with it; `lost` is told where it refuses.
    fn appeared(self: &Rc<Self>, owner: &str, lost: Rc<dyn Fn(Error)>) {
        if self.registered_with.borrow().as_deref() == Some(owner) {
            return;
        }
        self.withdrawn();
        let agent = Agent {
            inner: self.clone(),
        };
        glib::MainContext::default().spawn_local(async move {
            if let Err(error) = agent.register().await {
                lost(error);
            }
        });
    }

    /// polkitd's name has no owner: the agent's requests end.
    fn vanished(&self) {
        if self.registered_with.take().is_some() {
            self.settings.journal.borrow_mut().say(
                Priority::Notice,
                &POLKIT_AGENT_AUTHORITY_LEFT,
                "polkitd left the system bus: its requests end, and the agent registers again when it returns",
            );
            self.withdrawn();
        }
    }

    /// No longer serves the interface, and ends every request: the one
    /// shown and those waiting, answered as withdrawn.
    fn withdrawn(&self) {
        if let Some(registration) = self.registration.take() {
            let _ = self.connection.unregister_object(registration);
        }
        for waiting in self.waiting.take() {
            waiting
                .invocation
                .return_dbus_error(interface::CANCELLED, "the agent ended");
        }
        let shown = self.shown.borrow().clone();
        if let Some(authentication) = shown {
            authentication.withdraw();
        }
    }

    /// Whether `sender` is polkitd: its user the authority's, the bus's
    /// owner of polkitd's name now, and the connection that took the
    /// registration. The bus is asked first, so the registration's answer,
    /// which came before the call, is taken in before the connection is
    /// compared.
    async fn sent_by_authority(&self, sender: Option<&str>) -> bool {
        // A bus names the sender of every call; none is nobody's.
        let sender = sender.unwrap_or_default();
        // The agent judges polkitd by its user, its name and its
        // registration; the one way to ask the bus who a sender is hands
        // its process's pidfd too, which is closed at once. Within
        // GDBus's default wait, as the agent's other questions to the bus.
        let user = atomos_desktop_kit::credentials::of(&self.connection, sender, -1)
            .await
            .ok()
            .map(|told| told.uid);
        let owner = self.owner_of(interface::AUTHORITY).await;
        // A database that does not answer names no authority: nothing is
        // carried out, and why is said.
        let authority = match self
            .settings
            .accounts
            .user_by_name(&self.settings.authority)
        {
            Ok(user) => user.map(|user| user.uid),
            Err(error) => {
                self.settings.journal.borrow_mut().say(
                    Priority::Error,
                    atomos_journal::message::user_database_not_answering(),
                    format_args!(
                        "{} is not looked up, so no call is taken for polkitd's: {}",
                        self.settings.authority,
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
                None
            }
        };
        user.is_some()
            && user == authority
            && owner.as_deref() == Some(sender)
            && self.registered_with.borrow().as_deref() == Some(sender)
    }

    /// The unique name of the connection that owns `name` now, as the bus
    /// says (`GetNameOwner`); none where it names none.
    async fn owner_of(&self, name: &str) -> Option<String> {
        self.connection
            .call_future(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "GetNameOwner",
                Some(&(name,).to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                -1,
            )
            .await
            .ok()
            .and_then(|answer| answer.get::<(String,)>())
            .map(|(owner,)| owner)
    }

    /// Carries out a call of `sender`'s.
    async fn called(
        self: Rc<Self>,
        sender: Option<String>,
        call: Call,
        invocation: gio::DBusMethodInvocation,
    ) {
        if !self.sent_by_authority(sender.as_deref()).await {
            self.settings.journal.borrow_mut().say(
                Priority::Warning,
                &POLKIT_AGENT_CALLER_REFUSED,
                format_args!(
                    "a call of {} was refused: only polkitd may ask the agent",
                    sender.as_deref().unwrap_or("an unnamed sender")
                ),
            );
            invocation.return_dbus_error(interface::FAILED, "only polkitd may ask the agent");
            return;
        }
        match call {
            Call::Begin(begin) => self.begin(begin, invocation),
            Call::Cancel(cookie) => self.cancel(&cookie, invocation),
        }
    }

    /// A request: judged, and shown or put in the queue.
    fn begin(self: &Rc<Self>, begin: Begin, invocation: gio::DBusMethodInvocation) {
        let refused = |why: String| {
            self.settings.journal.borrow_mut().say(
                Priority::Notice,
                &POLKIT_AGENT_REQUEST_REFUSED,
                format_args!("a request was refused: {why}"),
            );
            invocation
                .clone()
                .return_dbus_error(interface::FAILED, &why);
        };
        let request = match Request::judged(
            begin.action,
            begin.message,
            begin.icon,
            begin.details,
            begin.cookie,
            &begin.identities,
        ) {
            Ok(request) => request,
            Err(refusal) => return refused(atomos_error::said(&refusal)),
        };
        if let Err(foreign) = self.session.judge(&self.settings.places, request.subject()) {
            return refused(format!(
                "{}: {}",
                request.action,
                atomos_error::said(&foreign)
            ));
        }
        let identities: Vec<Identity> = match self
            .settings
            .accounts
            .users_by_uid(request.users.iter().copied())
        {
            Ok(listing) => {
                if let Some(left_out) = listing.left_out() {
                    self.settings.journal.borrow_mut().say(
                        Priority::Warning,
                        atomos_journal::message::user_records_refused(),
                        left_out,
                    );
                }
                listing.users.iter().map(Identity::of).collect()
            }
            Err(unanswered) => {
                return refused(format!(
                    "{}: {}",
                    request.action,
                    atomos_error::said(&unanswered)
                ));
            }
        };
        if identities.is_empty() {
            return refused(format!(
                "{}: no user offered has an account here",
                request.action
            ));
        }
        if self.waiting.borrow().len() >= WAITING_LIMIT {
            return refused(format!(
                "{}: {WAITING_LIMIT} requests wait already",
                request.action
            ));
        }
        self.settings.journal.borrow_mut().say(
            Priority::Info,
            &POLKIT_AGENT_AUTHENTICATION_ASKED,
            format_args!(
                "authentication asked for {} by process {}",
                request.action,
                request.subject().unwrap_or_default()
            ),
        );
        self.waiting.borrow_mut().push_back(Waiting {
            request,
            identities,
            invocation,
        });
        self.next();
    }

    /// polkitd withdrew the request of `cookie`.
    fn cancel(&self, cookie: &str, invocation: gio::DBusMethodInvocation) {
        let shown = self
            .shown
            .borrow()
            .clone()
            .filter(|shown| shown.cookie() == cookie);
        if let Some(authentication) = shown {
            authentication.withdraw();
            invocation.return_value(None);
            return;
        }
        let position = self
            .waiting
            .borrow()
            .iter()
            .position(|waiting| waiting.request.cookie == cookie);
        let taken = position.and_then(|position| self.waiting.borrow_mut().remove(position));
        if let Some(waiting) = taken {
            waiting
                .invocation
                .return_dbus_error(interface::CANCELLED, "polkitd withdrew the authentication");
            invocation.return_value(None);
        } else {
            invocation.return_dbus_error(interface::FAILED, "no authentication has that cookie");
        }
    }

    /// Shows the next request's dialog, where none is shown.
    fn next(self: &Rc<Self>) {
        if self.shown.borrow().is_some() {
            return;
        }
        let Some(waiting) = self.waiting.borrow_mut().pop_front() else {
            return;
        };
        let chosen = accounts::chosen(&waiting.identities, self.session.uid()).unwrap_or_default();
        let action = waiting.request.action.clone();
        let authentication = Authentication::start(
            waiting.request,
            waiting.identities,
            chosen,
            self.settings.helper.clone(),
            self.settings.journal.clone(),
        );
        self.shown.replace(Some(authentication.clone()));
        // Held until the dialog ends, which unregistering makes it do.
        let inner = self.clone();
        let invocation = waiting.invocation;
        glib::MainContext::default().spawn_local(async move {
            let outcome = authentication.outcome().await;
            inner.ended(&invocation, &action, outcome);
        });
    }

    /// The dialog shown, of `action`, ended `outcome`: polkitd's call
    /// `invocation` is answered, and the next request shown.
    fn ended(
        self: &Rc<Self>,
        invocation: &gio::DBusMethodInvocation,
        action: &str,
        outcome: Outcome,
    ) {
        self.shown.replace(None);
        let how = match outcome {
            Outcome::Authenticated => {
                invocation.clone().return_value(None);
                "authenticated"
            }
            Outcome::Dismissed => {
                invocation.clone().return_dbus_error(
                    interface::CANCELLED,
                    "the person dismissed the authentication dialog",
                );
                "dismissed"
            }
            Outcome::Withdrawn => {
                invocation
                    .clone()
                    .return_dbus_error(interface::CANCELLED, "polkitd withdrew the authentication");
                "withdrawn"
            }
        };
        self.settings.journal.borrow_mut().say(
            Priority::Info,
            &POLKIT_AGENT_AUTHENTICATION_ENDED,
            format_args!("the authentication for {action} ended {how}"),
        );
        let inner = self.clone();
        glib::idle_add_local_once(move || inner.next());
    }
}
