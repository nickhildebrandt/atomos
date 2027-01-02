// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's three objects on the session bus, as calls answered and
//! what follows from them: the messages to send.
//!
//! - `org.freedesktop.Notifications` at `/org/freedesktop/Notifications`
//!   ([`freedesktop::DESCRIBED`]): the Desktop Notifications Specification
//!   1.2 -- `Notify`, `CloseNotification`, `GetCapabilities`,
//!   `GetServerInformation`, and the signals `NotificationClosed`,
//!   `ActivationToken` and `ActionInvoked`, each sent to the
//!   notification's sender alone, so that no other client learns of it.
//! - `org.gtk.Notifications` at `/org/gtk/Notifications`
//!   ([`gtk::DESCRIBED`]): GLib's `GNotification` -- `AddNotification` and
//!   `RemoveNotification`; an action is answered by activating it in its
//!   application, through `org.freedesktop.Application`, as GNOME does.
//! - [`shell::NAME`] at [`shell::PATH`] ([`shell::DESCRIBED`]): what the
//!   shell's UI asks -- the list, the state, a notification dismissed,
//!   opened or its banner gone, Do Not Disturb, everything read -- and the
//!   signals it follows: `Added`, `Removed` and `StateChanged`.
//!
//! **Each object is served from its interface's one description**, the
//! crate atomos-notifications-interface's, by atomos-dbus's served form
//! ([`atomos_dbus::served`]): its `Introspect` document, its
//! `org.freedesktop.DBus.Properties` -- none of the three has a property,
//! so `GetAll` answers an empty dictionary --, and every refusal of what
//! it does not have, a method it does not describe or arguments of other
//! types than the method takes, are the description's, in its own words;
//! `org.freedesktop.DBus.Peer` is answered by the connection itself. The
//! paths above them -- `/`, `/org` and `/de/ts13/atomos` among them -- list
//! the objects below them to `Introspect`, as GDBus answers it; any other
//! call of a path nothing is served at is refused as to no object
//! ([`served::answer_unserved`]). The objects are described once, as the
//! daemon starts ([`Objects`]).
//!
//! **The person's act travels with the action.** A window may take the
//! focus only for an act of the person's, which the compositor vouches for
//! with an xdg-activation token (decision 0116). The person clicks in the
//! shell, not in the app, and the daemon is no Wayland client: so the
//! shell asks the compositor for a token for the notification's app as the
//! person presses, and hands it with `Invoke(id, action,
//! activation_token)` -- an empty one where it has none. The compositor
//! grants the shell's components a token whenever they ask, so that the
//! token stands for a press of the person's is the shell's to keep (the
//! desktop shell's notification list, uiportshell4's token step); the
//! daemon's is to send none but the one the shell handed for the act it
//! invokes. It makes no token and keeps none ([`ActivationToken`]): it
//! passes it to the notification's sender alone -- the specification's
//! `ActivationToken(id, activation_token)` right before its
//! `ActionInvoked`, as 1.2 orders -- or, for a GLib notification, restored
//! from disk or not, in the platform data of the call that activates its
//! application, under [`ACTIVATION_TOKEN`] and [`STARTUP_ID`]. Nothing
//! else sends a token: not a notification dismissed, closed by its sender
//! or its banner gone, not one invoked without a token; and of the
//! specification's, not one opened that has no default action or asked
//! for an action it does not have, which no `ActionInvoked` follows, nor
//! one restored from disk, whose sender is nobody.
//! Upstream's shell is the daemon too, and asks Mutter for the token in
//! its own process (`_emitActivationToken`).
//!
//! **Each sender reaches its own alone.** A notification is replaced or
//! closed only by the connection that sent it, through either interface:
//! another's `Notify` with its number, or `AddNotification` with its
//! application's and its own names, adds a notification of its own; its
//! `CloseNotification` or `RemoveNotification` closes nothing. One restored
//! from disk belongs to no connection: none may replace or close it, and no
//! signal of the specification's goes for it -- a unique name lasts as long
//! as its connection, and the next bus gives it to another process; the
//! person dismisses it through the shell, and a GLib one's action still
//! activates its application, by the application's own name. The bodies
//! of all of them, and what is done with them, are the shell's alone: the
//! shell's interface answers the connection that owns [`shell::SHELL`] on
//! the bus and no other -- any other's call of one of its methods,
//! whichever, is refused with `org.freedesktop.DBus.Error.AccessDenied` and
//! changes nothing -- and its signals are sent to that connection by name,
//! never broadcast, and not at all while nobody owns the name. The shell's
//! object's `Introspect` and `Properties` are answered to anyone: they say
//! what its description says, which is public, and nothing of the
//! notifications. Who owns the name the program follows by the bus's own
//! word alone, with atomos-dbus's follower of a name's owner
//! ([`atomos_dbus::owner::Followed`]): a forged change of the name, or one
//! the shell itself sends, makes nobody the shell.
//!
//! **The app a notification is of is its sender's.** Before a `Notify` or
//! an `AddNotification` is taken, the bus and the kernel are asked who sent
//! it ([`crate::caller`]): a process of an app's own unit notifies as that
//! app alone -- its `desktop-entry` hint and its `app_id` may name that app
//! or nothing, and a call that names another is refused with
//! `org.freedesktop.DBus.Error.AccessDenied` and changes nothing --, a
//! process of the person's outside every app's unit as the app it names,
//! and a sender that cannot be told is refused the same way, the error
//! saying why ([`crate::caller::Error`]). The shell is still told by the
//! name it owns: any process of the person's may own [`shell::SHELL`]
//! before the shell does, until the shell's parts are told by their place
//! too (roadmap M22.385); the broker refusing a confined app the names of
//! `de.ts13.atomos` closes that for the apps.
//!
//! A refusal of the daemon's own quotes nothing the caller wrote: it names
//! the method and the interface by the description's words.

use std::cell::LazyCell;
use std::mem::{Discriminant, discriminant};

use atomos_dbus::description::{self, Interface, Method, Object, Property, Signal};
use atomos_dbus::message::{self, Flags, Message};
use atomos_dbus::served::{self, Failure, Implementation, Outcome};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{ACCESS_DENIED, FAILED};
use atomos_dbus::value::{self, Array, Value};
use atomos_journal::message::notifications::NOTIFICATIONS_CALL_NOT_ANSWERED;
use atomos_journal::{Journal, Priority};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_notifications_interface::freedesktop::{self, Notify, Urgency};
use atomos_notifications_interface::{gtk, shell};

use crate::caller::{self, Caller};
use crate::store::{ActivationToken, Change, Notification, Origin, Reason, Store};

/// The names the daemon owns on the bus: the specification's, GLib's and
/// its own for the shell.
pub const NAMES: [ReverseDomainName; 3] = [freedesktop::NAME, gtk::NAME, shell::NAME];

/// What the daemon can show, as `GetCapabilities` says it.
pub const CAPABILITIES: [&str; 5] = [
    "actions",
    "body",
    "body-markup",
    "icon-static",
    "persistence",
];

/// The version of the specification followed.
pub const SPECIFICATION: &str = "1.2";

/// The paths of the daemon's objects.
const PATHS: [&str; 3] = [freedesktop::PATH, gtk::PATH, shell::PATH];

/// The daemon's three objects, each of its interface's one description:
/// described once, as the daemon starts.
#[derive(Debug)]
pub struct Objects {
    freedesktop: Object,
    gtk: Object,
    shell: Object,
}

impl Objects {
    /// The three, described.
    ///
    /// # Errors
    ///
    /// [`description::Error`] for a description that breaks a grammar of
    /// the D-Bus Specification's: none in practice, as
    /// atomos-notifications-interface holds each of its descriptions to
    /// them by a test.
    pub fn new() -> Result<Self, description::Error> {
        Ok(Self {
            freedesktop: Object::new(&[&freedesktop::DESCRIBED])?,
            gtk: Object::new(&[&gtk::DESCRIBED])?,
            shell: Object::new(&[&shell::DESCRIBED])?,
        })
    }

    /// The object served at `path`, where one is.
    fn at(&self, path: &str) -> Option<&Object> {
        match path {
            freedesktop::PATH => Some(&self.freedesktop),
            gtk::PATH => Some(&self.gtk),
            shell::PATH => Some(&self.shell),
            _ => None,
        }
    }
}

/// Why the daemon refuses a call of one of its methods, which its
/// description took.
#[derive(Debug)]
enum Refusal {
    /// Arguments the interface's reader does not take: none in practice,
    /// as the description held them to the method's signature before.
    Unread,
    /// A call of the shell's interface from a connection that is not the
    /// shell's.
    AccessDenied,
    /// A notification whose sender could not be told: why, as
    /// [`crate::caller`] says it, with every cause under it.
    Unidentified(String),
    /// A notification that names another app than the one its sender runs
    /// as.
    AnotherApp,
    /// The notifications could not be written as the shell's `List`
    /// answers them: none in practice, each being of one type.
    Unlisted(value::Error),
}

impl Refusal {
    /// The failure it answers the call of `method` of `interface` with,
    /// in the description's words.
    fn failure(self, interface: &'static Interface, method: &'static Method) -> Failure {
        let (name, of) = (method.name(), interface.name());
        match self {
            Self::Unread => {
                let refusal = served::Refusal::invalid_arguments(interface, method);
                Failure::new(refusal.name(), refusal.text())
            }
            Self::AccessDenied => Failure::new(
                ACCESS_DENIED,
                format!(
                    "{name} of {of} is answered to the owner of {} alone",
                    shell::SHELL
                ),
            ),
            Self::Unidentified(why) => Failure::new(
                ACCESS_DENIED,
                format!(
                    "{name} of {of} is taken from a sender the bus and the kernel tell alone, \
                     and {why}"
                ),
            ),
            Self::AnotherApp => Failure::new(
                ACCESS_DENIED,
                format!("{name} of {of} may name the app its sender runs as, and no other"),
            ),
            Self::Unlisted(error) => Failure::new(
                FAILED,
                format!(
                    "the notifications could not be listed: {}",
                    atomos_error::said(&error)
                ),
            ),
        }
    }
}

/// The specification's interface of an application that is activated
/// over the bus (the Desktop Entry Specification, "D-Bus Activation").
const APPLICATION: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.Application");

/// GIO's separator of an action's name and its string target.
const TARGET: &str = "::";

/// The key of the activation token in the platform data of a call of
/// `org.freedesktop.Application` (the Desktop Entry Specification, "D-Bus
/// Activation"; decision 0239).
pub const ACTIVATION_TOKEN: &str = "activation-token";

/// The key under which the platform data carries the same token for the
/// toolkits that read the startup notification's identifier (GTK 3), as
/// GIO writes both (decision 0238).
pub const STARTUP_ID: &str = "desktop-startup-id";

/// The causes the daemon met a call's answer it could not make for, as it
/// has said them: each said once. The same defect met again -- by a caller
/// that repeats the call that meets it -- is answered failed as before and
/// said no more, so that no caller fills the journal with it. A cause is
/// the kind of [`served::Error`], and of its message's error where it is
/// one: a few dozen at most.
#[derive(Debug, Default)]
pub struct Unanswered {
    said: Vec<Cause>,
}

/// The kind of cause an answer could not be made for ([`Unanswered`]).
type Cause = (
    Discriminant<served::Error>,
    Option<Discriminant<message::Error>>,
);

impl Unanswered {
    /// `call`'s answer as the daemon sends it: the one [`answer`] made,
    /// `answered`, or, where none could be made, the caller answered failed,
    /// what the call changed announced, and the cause said to `journal` the
    /// first time it is met.
    pub fn settled(
        &mut self,
        call: &Message,
        answered: Result<Answer, Unmade>,
        journal: &mut dyn Journal,
    ) -> Answer {
        answered.unwrap_or_else(|unmade| self.unanswered(call, unmade, journal))
    }

    /// `call`, whose answer could not be made for `unmade`'s error, as the
    /// daemon answers it: the caller answered the bus's [`FAILED`] where it
    /// waits for an answer and one can be made of the call -- as
    /// atomos-dbus's dispatcher answers an object that cannot answer --, so
    /// that every app, which notifies through the daemon, is answered on;
    /// what the call changed announced after it, as after a made answer, so
    /// that the shell shows what the store holds; and the cause said to
    /// `journal` where it was not yet. The store may have changed before the
    /// answer failed: it is written again.
    fn unanswered(&mut self, call: &Message, unmade: Unmade, journal: &mut dyn Journal) -> Answer {
        let Unmade { error, announced } = unmade;
        let cause = cause_of(&error);
        if !self.said.contains(&cause) {
            self.said.push(cause);
            journal.say(
                Priority::Error,
                &NOTIFICATIONS_CALL_NOT_ANSWERED,
                format_args!(
                    "{} of {} from {} could not be answered, answered as failed, and the same \
                     cause is said no more: {}",
                    call.member().map_or("no member", AsRef::as_ref),
                    call.interface().map_or("no interface", AsRef::as_ref),
                    call.sender().map_or("no sender", AsRef::as_ref),
                    atomos_error::said(&error),
                ),
            );
        }
        let failed = (!call.flags().contains(Flags::NO_REPLY_EXPECTED))
            .then(|| {
                Message::error(
                    call,
                    FAILED,
                    "the notification daemon could not make its answer",
                )
                .ok()
            })
            .flatten();
        Answer {
            messages: failed.into_iter().chain(announced).collect(),
            changed: true,
        }
    }
}

/// The kind of cause `error` is.
fn cause_of(error: &served::Error) -> Cause {
    let message = match error {
        served::Error::Message(inner) => Some(discriminant(inner)),
        served::Error::Mistyped { .. } => None,
    };
    (discriminant(error), message)
}

/// What one call made: the messages to send, and whether the store
/// changed.
#[derive(Debug, Default)]
pub struct Answer {
    /// The reply first, then signals and calls, in order.
    pub messages: Vec<Message>,
    /// Whether the store changed.
    pub changed: bool,
}

/// `call` answered by `objects` on `store` at `time_us`, with `version` as
/// the server's; `owner` the connection that owns [`shell::SHELL`], where
/// one does. Who sent it, `told`, is asked only of a notification's call:
/// why not where the sender could not be told ([`crate::caller`]), which
/// the refusal says.
///
/// # Errors
///
/// [`Unmade`] where an answer could not be made of what the daemon gave: a
/// defect, as every value it gives is of its method's type; with what the
/// call changed announced all the same. The daemon answers it as
/// [`Unanswered::settled`] says and serves on.
pub fn answer(
    objects: &Objects,
    store: &mut Store,
    call: &Message,
    owner: Option<&str>,
    told: impl FnOnce() -> Result<Caller, caller::Error>,
    time_us: i64,
    version: &str,
) -> Result<Answer, Unmade> {
    let path = call.path().map_or("/", AsRef::as_ref);
    let below = served::children(PATHS, path);
    let Some(object) = objects.at(path) else {
        let reply = served::answer_unserved(&below, call).map_err(served::Error::from)?;
        return Ok(Answer {
            messages: reply.into_iter().collect(),
            changed: false,
        });
    };
    let mut serving = Serving {
        store,
        sender: call
            .sender()
            .map_or_default(|sender| sender.as_ref().to_owned()),
        owner,
        told: LazyCell::new(told),
        time_us,
        version,
        changes: Vec::new(),
    };
    let answered = served::answer(object, &below, call, &mut serving);
    // What the call changed is announced whether or not its answer could be
    // made: the store holds it either way.
    let changes = std::mem::take(&mut serving.changes);
    let altered = !changes.is_empty();
    let mut announcements = Vec::new();
    for change in changes {
        announcements.extend(announced(serving.store, change, owner));
    }
    match answered {
        Ok(answered) => Ok(Answer {
            messages: answered
                .reply
                .into_iter()
                .chain(answered.signal)
                .chain(announcements)
                .collect(),
            changed: altered,
        }),
        Err(error) => Err(Unmade {
            error,
            announced: announcements,
        }),
    }
}

/// A call whose answer could not be made ([`answer`]): why, and the
/// messages that announce what it changed before, which the daemon sends
/// all the same ([`Unanswered::settled`]).
#[derive(Debug, thiserror::Error)]
#[error("the notification daemon could not make its answer")]
pub struct Unmade {
    /// Why the answer could not be made.
    #[source]
    pub error: served::Error,
    /// What the call changed, announced as a made answer announces it.
    pub announced: Vec<Message>,
}

impl From<served::Error> for Unmade {
    /// `error`, met before the call changed anything.
    fn from(error: served::Error) -> Self {
        Self {
            error,
            announced: Vec::new(),
        }
    }
}

/// The daemon as its objects' implementation: their methods carried out on
/// its store, the changes they make kept to be announced after the reply.
struct Serving<'a, F> {
    store: &'a mut Store,
    /// The call's sender, by its unique name.
    sender: String,
    /// The connection that owns [`shell::SHELL`], where one does.
    owner: Option<&'a str>,
    /// Who sent the call, asked once and only of a notification's call.
    told: LazyCell<Result<Caller, caller::Error>, F>,
    time_us: i64,
    version: &'a str,
    /// What the call changed, in order.
    changes: Vec<Change>,
}

/// The body of a reply, and the changes that follow; or why the daemon
/// refused the call.
type Done = Result<(Vec<Value>, Vec<Change>), Refusal>;

impl<F: FnOnce() -> Result<Caller, caller::Error>> Implementation for Serving<'_, F> {
    fn call(
        &mut self,
        interface: &'static Interface,
        method: &'static Method,
        call: &Message,
    ) -> Outcome {
        let arguments = call.body().unwrap_or_default();
        let name = interface.name();
        let done = if name == shell::NAME {
            self.of_the_shell(method, arguments)
        } else if name == gtk::NAME {
            self.of_glib(method, arguments)
        } else {
            self.of_the_specification(method, arguments)
        };
        match done {
            Ok((values, changes)) => {
                self.changes.extend(changes);
                Outcome::Returned(values)
            }
            Err(refusal) => Outcome::Failed(refusal.failure(interface, method)),
        }
    }

    /// None of the daemon's interfaces describes a property: never asked.
    fn property(&self, _: &'static Interface, _: &'static Property) -> Value {
        Value::Boolean(false)
    }
}

impl<F: FnOnce() -> Result<Caller, caller::Error>> Serving<'_, F> {
    /// `method` of the specification's interface, with `arguments`.
    fn of_the_specification(&mut self, method: &Method, arguments: &[Value]) -> Done {
        if *method == freedesktop::NOTIFY {
            notify(
                self.store,
                arguments,
                &self.sender,
                &self.told,
                self.time_us,
            )
        } else if *method == freedesktop::CLOSE_NOTIFICATION {
            close_notification(self.store, arguments, &self.sender)
        } else if *method == freedesktop::GET_CAPABILITIES {
            let capabilities = CAPABILITIES.iter().map(|word| (*word).to_owned()).collect();
            Ok((vec![Array::of_strings(capabilities).into()], Vec::new()))
        } else {
            // `GetServerInformation`, the one method of the interface left.
            Ok((
                vec![
                    "atomos".into(),
                    "atomos".into(),
                    self.version.into(),
                    SPECIFICATION.into(),
                ],
                Vec::new(),
            ))
        }
    }

    /// `method` of GLib's interface, with `arguments`.
    fn of_glib(&mut self, method: &Method, arguments: &[Value]) -> Done {
        if *method == gtk::ADD_NOTIFICATION {
            add_notification(
                self.store,
                arguments,
                &self.sender,
                &self.told,
                self.time_us,
            )
        } else {
            // `RemoveNotification`, the one method of the interface left.
            remove_notification(self.store, arguments, &self.sender)
        }
    }

    /// `method` of the shell's interface, with `arguments`: refused unless
    /// its sender owns [`shell::SHELL`].
    fn of_the_shell(&mut self, method: &Method, arguments: &[Value]) -> Done {
        if self.owner != Some(self.sender.as_str()) {
            return Err(Refusal::AccessDenied);
        }
        let store = &mut *self.store;
        if *method == shell::LIST {
            let shown: Vec<shell::Shown> = store.notifications().iter().map(shown).collect();
            let listed = shell::listed(&shown).map_err(Refusal::Unlisted)?;
            Ok((vec![listed.into()], Vec::new()))
        } else if *method == shell::STATE {
            Ok((state(store).values(), Vec::new()))
        } else if *method == shell::DISMISS {
            Ok((Vec::new(), store.close(id(arguments)?, Reason::Dismissed)))
        } else if *method == shell::BANNER_DONE {
            Ok((Vec::new(), store.banner_done(id(arguments)?)))
        } else if *method == shell::INVOKE {
            invoke(store, arguments)
        } else if *method == shell::SET_DO_NOT_DISTURB {
            let [Value::Boolean(on)] = arguments else {
                return Err(Refusal::Unread);
            };
            Ok((Vec::new(), store.set_do_not_disturb(*on)))
        } else {
            // `MarkRead`, the one method of the interface left.
            Ok((Vec::new(), store.mark_read()))
        }
    }
}

/// The app a notification is of, which names `named` and was sent by the
/// caller `told` says: an app's own, which names that app or none; the
/// host's, which names any.
fn appointed(told: &Result<Caller, caller::Error>, named: &str) -> Result<String, Refusal> {
    match told {
        Ok(Caller::App(app)) if named.is_empty() || named == app.as_str() => Ok(app.to_string()),
        Ok(Caller::App(_)) => Err(Refusal::AnotherApp),
        Ok(Caller::Host) => Ok(named.to_owned()),
        Err(why) => Err(Refusal::Unidentified(atomos_error::said(why))),
    }
}

/// `Notify(app_name, replaces_id, app_icon, summary, body, actions, hints,
/// expire_timeout)`, read by the interface's [`Notify`] and sent by the
/// caller `told` says. The timeout is the shell's to decide, as GNOME
/// decides it.
fn notify<F: FnOnce() -> Result<Caller, caller::Error>>(
    store: &mut Store,
    arguments: &[Value],
    sender: &str,
    told: &LazyCell<Result<Caller, caller::Error>, F>,
    time_us: i64,
) -> Done {
    let Notify {
        app_name,
        replaces_id,
        app_icon,
        summary,
        body,
        actions,
        hints,
        ..
    } = Notify::read(arguments).map_err(|_| Refusal::Unread)?;
    let mut default_action = None;
    let mut named = Vec::new();
    for (key, label) in actions {
        if key == freedesktop::DEFAULT_ACTION {
            default_action = Some(key);
        } else {
            named.push((key, label));
        }
    }
    let icon = if app_icon.is_empty() {
        hints.image_path.unwrap_or_default()
    } else {
        app_icon
    };
    let entry = hints.desktop_entry.as_deref().unwrap_or_default();
    let app_id = appointed(LazyCell::force(told), entry.trim_end_matches(".desktop"))?;
    let notification = Notification {
        id: 0,
        app_name,
        app_id,
        summary,
        body,
        icon,
        default_action,
        actions: named,
        urgency: hints.urgency.unwrap_or_default(),
        resident: hints.resident,
        transient: hints.transient,
        time_us: 0,
        unread: false,
        origin: Origin::Freedesktop {
            sender: Some(sender.to_owned()),
        },
    };
    let (id, changes) = store.add(notification, replaces_id, time_us);
    Ok((vec![id.into()], changes))
}

/// `CloseNotification(id)`: only its own sender's.
fn close_notification(store: &mut Store, arguments: &[Value], sender: &str) -> Done {
    let id = id(arguments)?;
    let own = store.get(id).is_some_and(|kept| {
        kept.origin
            == Origin::Freedesktop {
                sender: Some(sender.to_owned()),
            }
    });
    let changes = if own {
        store.close(id, Reason::Closed)
    } else {
        Vec::new()
    };
    Ok((Vec::new(), changes))
}

/// `AddNotification(app_id, id, notification)`: GLib's serialised
/// `GNotification`, its title, body, icon, priority, default action and
/// buttons; an action's string target kept in GIO's detailed form. It
/// replaces the one of the same names only where `sender` sent that one,
/// as `Notify` does: another's of the same names stays, and this is added
/// beside it. Sent by the caller `told` says.
fn add_notification<F: FnOnce() -> Result<Caller, caller::Error>>(
    store: &mut Store,
    arguments: &[Value],
    sender: &str,
    told: &LazyCell<Result<Caller, caller::Error>, F>,
    time_us: i64,
) -> Done {
    let [
        Value::String(app_id),
        Value::String(gtk_id),
        Value::Array(fields),
    ] = arguments
    else {
        return Err(Refusal::Unread);
    };
    let field = |key: &str| fields.entry(key).and_then(Value::variant);
    let text = |key: &str| {
        field(key)
            .and_then(Value::string)
            .unwrap_or_default()
            .to_owned()
    };
    let default_action = field("default-action")
        .and_then(Value::string)
        .map(|action| detailed(action, field("default-action-target")));
    let actions = field("buttons")
        .and_then(Value::array)
        .map_or_default(|buttons| {
            buttons
                .items()
                .iter()
                .filter_map(|button| {
                    let button = button.array()?;
                    let label = button.entry("label")?.variant()?.string()?;
                    let action = button.entry("action")?.variant()?.string()?;
                    Some((
                        detailed(action, button.entry("target").and_then(Value::variant)),
                        label.to_owned(),
                    ))
                })
                .collect()
        });
    let urgency = match text("priority").as_str() {
        "low" => Urgency::Low,
        "urgent" => Urgency::Critical,
        _ => Urgency::Normal,
    };
    let app_id = appointed(LazyCell::force(told), app_id)?;
    let replaces = store.gtk(sender, &app_id, gtk_id).unwrap_or(0);
    let notification = Notification {
        id: 0,
        app_name: String::new(),
        app_id,
        summary: text("title"),
        body: text("body"),
        icon: field("icon").map_or_default(icon),
        default_action,
        actions,
        urgency,
        resident: false,
        transient: false,
        time_us: 0,
        unread: false,
        origin: Origin::Gtk {
            sender: Some(sender.to_owned()),
            id: gtk_id.clone(),
        },
    };
    let (_, changes) = store.add(notification, replaces, time_us);
    Ok((Vec::new(), changes))
}

/// `RemoveNotification(app_id, id)`: only its own sender's, as
/// `CloseNotification`.
fn remove_notification(store: &mut Store, arguments: &[Value], sender: &str) -> Done {
    let [Value::String(app_id), Value::String(gtk_id)] = arguments else {
        return Err(Refusal::Unread);
    };
    let changes = store
        .gtk(sender, app_id, gtk_id)
        .map_or_default(|id| store.close(id, Reason::Closed));
    Ok((Vec::new(), changes))
}

/// `Invoke(id, action, activation_token)`: the default action where
/// `action` is empty; `activation_token` the compositor's token for the
/// person's act, none where it is empty.
fn invoke(store: &mut Store, arguments: &[Value]) -> Done {
    let [
        Value::Uint32(id),
        Value::String(action),
        Value::String(activation_token),
    ] = arguments
    else {
        return Err(Refusal::Unread);
    };
    let Some((notification, known, changes)) = store.invoke(*id, action) else {
        return Ok((Vec::new(), Vec::new()));
    };
    let key = if action.is_empty() {
        notification.default_action.clone().unwrap_or_default()
    } else {
        action.clone()
    };
    let activation_token = ActivationToken::given(activation_token);
    let mut invoked = Vec::new();
    if known {
        invoked.push(Change::Invoked {
            notification,
            key,
            activation_token,
        });
    } else if action.is_empty() {
        invoked.push(Change::Opened {
            notification,
            activation_token,
        });
    }
    invoked.extend(changes);
    Ok((Vec::new(), invoked))
}

/// The one argument of a call that takes a notification's number.
fn id(arguments: &[Value]) -> Result<u32, Refusal> {
    match arguments {
        [Value::Uint32(id)] => Ok(*id),
        _ => Err(Refusal::Unread),
    }
}

/// A GLib icon's serialised form, `(sv)`, as a name or a path: a themed
/// icon's first name, a file icon's path.
fn icon(serialised: &Value) -> String {
    match serialised.fields() {
        Some([Value::String(kind), Value::Variant(inner)]) => match (kind.as_str(), inner.as_ref())
        {
            ("themed", Value::Array(names)) => names
                .items()
                .first()
                .and_then(Value::string)
                .unwrap_or_default()
                .to_owned(),
            ("file", Value::String(path)) => path.clone(),
            _ => String::new(),
        },
        _ => serialised.string().unwrap_or_default().to_owned(),
    }
}

/// An action's name with its target in GIO's detailed form, where the
/// target is a string; any other target is not kept.
fn detailed(action: &str, target: Option<&Value>) -> String {
    match target.and_then(Value::string) {
        Some(target) => format!("{action}{TARGET}{target}"),
        None => action.to_owned(),
    }
}

/// A notification as the shell's interface carries it ([`shell::Shown`]).
fn shown(kept: &Notification) -> shell::Shown {
    shell::Shown {
        id: kept.id,
        app_id: kept.app_id.clone(),
        app_name: kept.app_name.clone(),
        summary: kept.summary.clone(),
        body: kept.body.clone(),
        icon: kept.icon.clone(),
        urgency: kept.urgency,
        time_us: kept.time_us,
        unread: kept.unread,
        actions: kept.actions.clone(),
    }
}

/// Do Not Disturb and the count of the unread, as the shell's interface
/// carries them.
fn state(store: &Store) -> shell::State {
    shell::State {
        do_not_disturb: store.do_not_disturb(),
        unread: store.unread(),
    }
}

/// The messages `change` sends; the shell's signals to `owner`, where a
/// connection owns [`shell::SHELL`].
fn announced(store: &Store, change: Change, owner: Option<&str>) -> Vec<Message> {
    let mut messages = Vec::new();
    match change {
        Change::Shown {
            notification,
            banner,
        } => {
            messages.extend(to_shell(
                owner,
                &shell::ADDED,
                vec![shown(&notification).value(), banner.into()],
            ));
        }
        Change::Closed {
            notification,
            reason,
        } => {
            if let Origin::Freedesktop {
                sender: Some(sender),
            } = &notification.origin
            {
                messages.extend(to_sender(
                    sender,
                    &freedesktop::NOTIFICATION_CLOSED,
                    vec![notification.id.into(), (reason as u32).into()],
                ));
            }
            messages.extend(to_shell(
                owner,
                &shell::REMOVED,
                vec![notification.id.into()],
            ));
        }
        Change::State => {
            messages.extend(to_shell(
                owner,
                &shell::STATE_CHANGED,
                state(store).values(),
            ));
        }
        Change::Invoked {
            notification,
            key,
            activation_token,
        } => match &notification.origin {
            Origin::Freedesktop {
                sender: Some(sender),
            } => {
                // The token first, as the specification orders: the
                // sender holds it when it acts on the action.
                if let Some(token) = activation_token {
                    messages.extend(to_sender(
                        sender,
                        &freedesktop::ACTIVATION_TOKEN,
                        vec![notification.id.into(), token.as_str().into()],
                    ));
                }
                messages.extend(to_sender(
                    sender,
                    &freedesktop::ACTION_INVOKED,
                    vec![notification.id.into(), key.into()],
                ));
            }
            // Restored from disk: nobody to tell.
            Origin::Freedesktop { sender: None } => {}
            Origin::Gtk { .. } => messages.extend(activated(
                &notification.app_id,
                Some(&key),
                activation_token.as_ref(),
            )),
        },
        Change::Opened {
            notification,
            activation_token,
        } => {
            if matches!(notification.origin, Origin::Gtk { .. }) {
                messages.extend(activated(
                    &notification.app_id,
                    None,
                    activation_token.as_ref(),
                ));
            }
        }
    }
    messages
}

/// `signal` of the shell's interface, to `owner` alone; none where nobody
/// owns [`shell::SHELL`].
fn to_shell(owner: Option<&str>, signal: &Signal, body: Vec<Value>) -> Option<Message> {
    shell::to_shell(owner?, signal, body).ok()
}

/// `signal` of the specification's interface, to `sender` alone, a unique
/// name the bus gave.
fn to_sender(sender: &str, signal: &Signal, body: Vec<Value>) -> Option<Message> {
    freedesktop::to_sender(sender, signal, body).ok()
}

/// The call that activates `app_id`: its action `key` (`app.name`, with a
/// string target after `::`), or the application itself where there is
/// none -- `org.freedesktop.Application`'s `ActivateAction` or `Activate`
/// on the application's own name and object, with no reply asked, and
/// `activation_token`, where the person's act came with one, in its
/// platform data. `None` where the identifier makes no bus name.
fn activated(
    app_id: &str,
    key: Option<&str>,
    activation_token: Option<&ActivationToken>,
) -> Option<Message> {
    let path = format!("/{}", app_id.replace('.', "/").replace('-', "_"));
    let platform_data = || {
        let entries = activation_token.map_or_default(|token| {
            [ACTIVATION_TOKEN, STARTUP_ID]
                .into_iter()
                .map(|key| (key.into(), Value::Variant(Box::new(token.as_str().into()))))
                .collect()
        });
        Array::dictionary(Type::String, Type::Variant, entries).ok()
    };
    let (member, body) = match key {
        Some(key) => {
            let (name, target) = key
                .split_once(TARGET)
                .map_or((key, None), |(name, target)| (name, Some(target)));
            let name = name.strip_prefix("app.").unwrap_or(name);
            let targets =
                target.map_or_default(|target| vec![Value::Variant(Box::new(target.into()))]);
            (
                "ActivateAction",
                vec![
                    name.into(),
                    Array::new(Type::Variant, targets).ok()?.into(),
                    platform_data()?.into(),
                ],
            )
        }
        None => ("Activate", vec![platform_data()?.into()]),
    };
    Message::method_call(&path, member)
        .and_then(|call| call.with_interface(APPLICATION))
        .and_then(|call| call.with_destination(app_id))
        .and_then(|call| call.with_body(body))
        .map(|call| call.with_flags(Flags::NO_REPLY_EXPECTED))
        .ok()
}

#[cfg(test)]
mod tests {
    use std::cell::LazyCell;

    use atomos_dbus::description::{Access, Property};
    use atomos_dbus::message::Message;
    use atomos_dbus::served::{self, Implementation, Outcome, children};
    use atomos_dbus::specified::FAILED;
    use atomos_dbus::value::{self, Value};
    use atomos_notifications_interface::{freedesktop, gtk, shell};

    use super::{Objects, PATHS, Refusal, Serving};
    use crate::caller::Caller;
    use crate::store::Store;

    /// The sender of the calls below, the shell's owner.
    const SENDER: &str = ":1.7";

    /// A property no interface of the daemon's describes.
    const ASKED: Property = Property::new("Asked", "b", Access::Read);

    /// Verifies: M3.418. Technique: partition -- each method that takes
    /// arguments, handed ones of another signature, which the description
    /// refuses before the daemon is asked. Oracle: specification --
    /// atomos-dbus's `InvalidArgs`, said as it says it, and nothing
    /// changed.
    #[test]
    fn arguments_no_reader_takes_are_refused_as_invalid_and_change_nothing() {
        let mut store = Store::default();
        let mut serving = Serving {
            store: &mut store,
            sender: SENDER.to_owned(),
            owner: Some(SENDER),
            told: LazyCell::new(|| Ok(Caller::Host)),
            time_us: 0,
            version: "0",
            changes: Vec::new(),
        };
        for (interface, method) in [
            (&freedesktop::DESCRIBED, &freedesktop::NOTIFY),
            (&freedesktop::DESCRIBED, &freedesktop::CLOSE_NOTIFICATION),
            (&gtk::DESCRIBED, &gtk::ADD_NOTIFICATION),
            (&gtk::DESCRIBED, &gtk::REMOVE_NOTIFICATION),
            (&shell::DESCRIBED, &shell::DISMISS),
            (&shell::DESCRIBED, &shell::BANNER_DONE),
            (&shell::DESCRIBED, &shell::INVOKE),
            (&shell::DESCRIBED, &shell::SET_DO_NOT_DISTURB),
        ] {
            let call = Message::method_call("/", method.name())
                .and_then(|call| call.with_body(vec![Value::from("other")]))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let Outcome::Failed(failure) = serving.call(interface, method, &call) else {
                panic!("{} was not refused", method.name());
            };
            let refusal = served::Refusal::invalid_arguments(interface, method);
            assert_eq!(failure.name(), refusal.name(), "{}", method.name());
            assert_eq!(failure.text(), refusal.text(), "{}", method.name());
        }
        assert_eq!(serving.changes, []);
        assert_eq!(serving.store.notifications().len(), 0);
        // No interface of the daemon's describes a property: were one
        // asked, it would be answered, not panicked over.
        assert_eq!(
            serving.property(&shell::DESCRIBED, &ASKED),
            Value::Boolean(false)
        );
    }

    /// Verifies: M3.418. Technique: example. Oracle: specification --
    /// the `Failed` of the D-Bus Specification, with the cause said whole.
    #[test]
    fn notifications_that_cannot_be_listed_are_answered_failed_with_why() {
        let unlisted = Refusal::Unlisted(value::Error::Key {
            key: String::from("v"),
        });
        let failure = unlisted.failure(&shell::DESCRIBED, &shell::LIST);
        assert_eq!(failure.name(), FAILED);
        assert_eq!(
            failure.text(),
            "the notifications could not be listed: a dictionary's key of v is no basic type"
        );
    }

    #[test]
    fn the_paths_above_the_objects_list_the_way_to_them_and_the_objects_none() {
        // Technique: partition -- the root, a path on the way, one shared
        // by two objects, an object's own, and one beside them. Oracle:
        // the three paths of atomos-notifications-interface.
        assert_eq!(children(PATHS, "/"), ["org", "de"]);
        assert_eq!(children(PATHS, "/org"), ["freedesktop", "gtk"]);
        assert_eq!(children(PATHS, "/org/freedesktop"), ["Notifications"]);
        assert_eq!(children(PATHS, "/de/ts13/atomos"), ["Notifications1"]);
        for none in [
            "/org/freedesktop/Notifications",
            "/de/ts13/atomos/Notifications1",
            "/or",
            "/org/freedesktop/Notifications/below",
        ] {
            assert_eq!(children(PATHS, none), Vec::<&str>::new(), "{none}");
        }
        let objects =
            Objects::new().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(objects.at("/org/gtk/Notifications").is_some());
        assert!(objects.at("/org/gtk").is_none());
    }
}
