// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's three interfaces on the session bus, as calls answered and
//! what follows from them: the messages to send.
//!
//! - `org.freedesktop.Notifications` at `/org/freedesktop/Notifications`:
//!   the Desktop Notifications Specification 1.2 -- `Notify`,
//!   `CloseNotification`, `GetCapabilities`, `GetServerInformation`, and
//!   the signals `NotificationClosed`, `ActivationToken` and
//!   `ActionInvoked`, each sent to the notification's sender alone, so that
//!   no other client learns of it.
//! - `org.gtk.Notifications` at `/org/gtk/Notifications`: GLib's
//!   `GNotification` -- `AddNotification` and `RemoveNotification`; an
//!   action is answered by activating it in its application, through
//!   `org.freedesktop.Application`, as GNOME does.
//! - [`INTERFACE`] at [`PATH`]: what the shell's UI asks -- the list, the
//!   state, a notification dismissed, opened or its banner gone, Do Not
//!   Disturb, everything read -- and the signals it follows: `Added`,
//!   `Removed` and `StateChanged`. Do Not Disturb is the person's setting
//!   of the desktop's, which the shell's toggle and the Settings change
//!   alike ([`crate::desktop`]): `SetDoNotDisturb` writes it, and is
//!   refused, changing nothing, where the project locks it.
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
//! shell's interface answers the connection that owns [`SHELL`] on the bus
//! and no other -- any other's call, whichever method, is refused with
//! `org.freedesktop.DBus.Error.AccessDenied` and changes nothing -- and its
//! signals are sent to that connection by name, never broadcast, and not
//! at all while nobody owns the name. Who owns it the program follows by
//! the bus's own word alone, with atomos-dbus's follower of a name's owner
//! ([`atomos_dbus::owner::Followed`]): a forged change of the name, or one
//! the shell itself sends, makes nobody the shell.
//!
//! A call that is not one of them, or whose arguments are not of its
//! signature, is answered with the bus's error for it, and nothing else
//! happens.
//!
//! **The app a notification is of is its sender's.** Before a `Notify` or
//! an `AddNotification` is taken, the bus and the kernel are asked who sent
//! it ([`crate::caller`]): a process of an app's own unit notifies as that
//! app alone -- its `desktop-entry` hint and its `app_id` may name that app
//! or nothing, and a call that names another is refused with
//! `org.freedesktop.DBus.Error.AccessDenied` and changes nothing --, a
//! process of the person's outside every app's unit as the app it names,
//! and a sender that cannot be told is refused the same way, the error
//! saying why ([`crate::caller::Error`]). The shell is
//! still told by the name it owns: any process of the person's may own
//! [`SHELL`] before the shell does, until the shell's parts are told by
//! their place too (roadmap M22.385); the broker refusing a confined app
//! the names of `de.ts13.atomos` closes that for the apps.

use atomos_dbus::message::{Flags, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::specified;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};

use crate::caller::{self, Caller};
use crate::store::{ActivationToken, Change, Notification, Origin, Reason, Store, Urgency};

/// The shell's interface.
pub const INTERFACE: ReverseDomainName = atomos_namespace::name!("Notifications1");

/// The name the shell's UI owns on the bus: its owner alone is answered on
/// [`INTERFACE`] and hears its signals.
pub const SHELL: ReverseDomainName = atomos_namespace::name!("DesktopShell");

/// The shell's interface's object.
pub const PATH: &str = atomos_namespace::reverse_domain_path!("Notifications1");

/// The specification's interface.
pub const FREEDESKTOP: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.Notifications");

/// The specification's object.
pub const FREEDESKTOP_PATH: &str = "/org/freedesktop/Notifications";

/// GLib's interface.
pub const GTK: ReverseDomainName =
    ReverseDomainName::standard(Standard::Gtk, "org.gtk.Notifications");

/// GLib's object.
pub const GTK_PATH: &str = "/org/gtk/Notifications";

/// The names the daemon owns on the bus.
pub const NAMES: [ReverseDomainName; 3] = [FREEDESKTOP, GTK, INTERFACE];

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

/// Why a call is refused, as the bus's error says it.
#[derive(Debug)]
enum Refusal {
    /// A method the daemon does not serve.
    UnknownMethod,
    /// Arguments not of the method's signature.
    InvalidArgs,
    /// A call of the shell's interface from a connection that is not the
    /// shell's.
    AccessDenied,
    /// A notification whose sender could not be told: why, as
    /// [`crate::caller`] says it.
    Unidentified(caller::Error),
    /// A notification that names another app than the one its sender runs
    /// as.
    AnotherApp,
    /// Do Not Disturb chosen where the project locks it: who holds the
    /// lock, as the library says it.
    Locked(String),
}

/// What came of Do Not Disturb chosen through the shell, written to the
/// person's setting of the desktop's ([`crate::desktop`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chosen {
    /// In force: written, or waiting to be.
    InForce,
    /// Locked by the project, held by the holder said: nothing changed.
    Locked(String),
}

impl Refusal {
    /// The error's name on the bus.
    const fn name(&self) -> ReverseDomainName {
        match self {
            Self::UnknownMethod => specified::UNKNOWN_METHOD,
            Self::InvalidArgs => specified::INVALID_ARGS,
            Self::AccessDenied | Self::Unidentified(_) | Self::AnotherApp | Self::Locked(_) => {
                specified::ACCESS_DENIED
            }
        }
    }

    /// What the error's message says of the call to `method`: of a sender
    /// that could not be told, the one of [`caller::Error`]'s reasons that
    /// held, with every cause under it.
    fn text(&self, method: &str) -> String {
        match self {
            Self::UnknownMethod => format!("{method} is no method of the daemon's"),
            Self::InvalidArgs => format!("{method} is not answered with these arguments"),
            Self::AccessDenied => {
                format!("{method} is answered to the owner of {SHELL} alone")
            }
            Self::Unidentified(why) => format!(
                "{method} is taken from a sender the bus and the kernel tell alone, and {}",
                atomos_error::said(why)
            ),
            Self::AnotherApp => {
                format!("{method} may name the app its sender runs as, and no other")
            }
            Self::Locked(holder) => {
                format!("{method} changes nothing: Do Not Disturb is locked: Set by {holder}")
            }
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

/// What one call made: the messages to send, and whether the store
/// changed.
#[derive(Debug, Default)]
pub struct Answer {
    /// The reply first, then signals and calls, in order.
    pub messages: Vec<Message>,
    /// Whether the store changed.
    pub changed: bool,
}

/// `call` answered on `store` at `time_us`, with `version` as the
/// server's; `shell` the connection that owns [`SHELL`], where one does.
/// Who sent it, `told`, is asked only of a notification's call: why not
/// where the sender could not be told ([`crate::caller`]), which the
/// refusal says. Do Not Disturb the shell asks for is written by `choose`
/// alone, the person's setting's writer, and the store follows what it
/// says came of it.
#[must_use]
pub fn answer(
    store: &mut Store,
    call: &Message,
    shell: Option<&str>,
    told: impl FnOnce() -> Result<Caller, caller::Error>,
    choose: impl FnOnce(bool) -> Chosen,
    time_us: i64,
    version: &str,
) -> Answer {
    let (interface, member) = match (call.interface(), call.member()) {
        (Some(interface), Some(member)) => (interface.as_ref(), member.as_ref()),
        _ => ("", ""),
    };
    // The interface the call is of, where it is one the daemon serves.
    let served = NAMES.into_iter().find(|name| interface == name.word());
    let arguments = call.body().unwrap_or_default();
    let sender = call
        .sender()
        .map_or_default(|sender| sender.as_ref().to_owned());
    let outcome = match (served, member) {
        (Some(INTERFACE), _) if shell != Some(sender.as_str()) => Err(Refusal::AccessDenied),
        (Some(FREEDESKTOP), "Notify") => notify(store, arguments, &sender, told, time_us),
        (Some(FREEDESKTOP), "CloseNotification") => close_notification(store, arguments, &sender),
        (Some(FREEDESKTOP), "GetCapabilities") => Ok((
            vec![
                Array::new(
                    Type::String,
                    CAPABILITIES.iter().map(|word| Value::from(*word)).collect(),
                )
                .map_or(Value::Boolean(false), Value::from),
            ],
            Vec::new(),
        )),
        (Some(FREEDESKTOP), "GetServerInformation") => Ok((
            vec![
                "atomos".into(),
                "atomos".into(),
                version.into(),
                SPECIFICATION.into(),
            ],
            Vec::new(),
        )),
        (Some(GTK), "AddNotification") => {
            add_notification(store, arguments, &sender, told, time_us)
        }
        (Some(GTK), "RemoveNotification") => remove_notification(store, arguments, &sender),
        (Some(INTERFACE), "List") => Ok((
            vec![listed(
                store.notifications().iter().map(described).collect(),
            )],
            Vec::new(),
        )),
        (Some(INTERFACE), "State") => Ok((
            vec![store.do_not_disturb().into(), store.unread().into()],
            Vec::new(),
        )),
        (Some(INTERFACE), "Dismiss") => {
            id(arguments).map(|id| (Vec::new(), store.close(id, Reason::Dismissed)))
        }
        (Some(INTERFACE), "BannerDone") => {
            id(arguments).map(|id| (Vec::new(), store.banner_done(id)))
        }
        (Some(INTERFACE), "Invoke") => invoke(store, arguments),
        (Some(INTERFACE), "SetDoNotDisturb") => match arguments {
            [Value::Boolean(on)] => match choose(*on) {
                Chosen::InForce => Ok((Vec::new(), store.set_do_not_disturb(*on))),
                Chosen::Locked(holder) => Err(Refusal::Locked(holder)),
            },
            _ => Err(Refusal::InvalidArgs),
        },
        (Some(INTERFACE), "MarkRead") => Ok((Vec::new(), store.mark_read())),
        _ => Err(Refusal::UnknownMethod),
    };
    let mut answer = Answer::default();
    match outcome {
        Ok((body, changes)) => {
            answer
                .messages
                .extend(Message::method_return(call).and_then(|reply| reply.with_body(body)));
            answer.changed = !changes.is_empty();
            for change in changes {
                answer.messages.extend(announced(store, change, shell));
            }
        }
        Err(refusal) => answer.messages.extend(Message::error(
            call,
            refusal.name(),
            &refusal.text(&format!("{interface}.{member}")),
        )),
    }
    // A call that asks no reply gets none.
    if call.flags().contains(Flags::NO_REPLY_EXPECTED) && !answer.messages.is_empty() {
        answer.messages.remove(0);
    }
    answer
}

/// The messages that tell the shell, its owner `shell`, of `changes` made
/// outside a call: Do Not Disturb changed by the person's setting's other
/// writer, the Settings, which the daemon hears by its watch.
#[must_use]
pub fn told(store: &Store, changes: Vec<Change>, shell: Option<&str>) -> Vec<Message> {
    changes
        .into_iter()
        .flat_map(|change| announced(store, change, shell))
        .collect()
}

/// The body of a reply, and the changes that follow; or the bus's error.
type Outcome = Result<(Vec<Value>, Vec<Change>), Refusal>;

/// The app a notification is of, which names `named` and was sent by the
/// caller `told` says: an app's own, which names that app or none; the
/// host's, which names any.
fn appointed(told: Result<Caller, caller::Error>, named: &str) -> Result<String, Refusal> {
    match told {
        Ok(Caller::App(app)) if named.is_empty() || named == app.as_str() => Ok(app.to_string()),
        Ok(Caller::App(_)) => Err(Refusal::AnotherApp),
        Ok(Caller::Host) => Ok(named.to_owned()),
        Err(why) => Err(Refusal::Unidentified(why)),
    }
}

/// `Notify(app_name, replaces_id, app_icon, summary, body, actions, hints,
/// expire_timeout)`, sent by the caller `told` says. The timeout is the
/// shell's to decide, as GNOME decides it.
fn notify(
    store: &mut Store,
    arguments: &[Value],
    sender: &str,
    told: impl FnOnce() -> Result<Caller, caller::Error>,
    time_us: i64,
) -> Outcome {
    let [
        Value::String(app_name),
        Value::Uint32(replaces),
        Value::String(app_icon),
        Value::String(summary),
        Value::String(body),
        Value::Array(actions),
        Value::Array(hints),
        Value::Int32(_),
    ] = arguments
    else {
        return Err(Refusal::InvalidArgs);
    };
    let words: Vec<&str> = actions.items().iter().filter_map(Value::string).collect();
    let hint = |key: &str| hints.entry(key).and_then(Value::variant);
    let text = |key: &str| {
        hint(key)
            .and_then(Value::string)
            .unwrap_or_default()
            .to_owned()
    };
    let flag = |key: &str| hint(key).and_then(Value::boolean).unwrap_or(false);
    let mut default_action = None;
    let mut named = Vec::new();
    for pair in words.as_chunks::<2>().0 {
        if pair[0] == "default" {
            default_action = Some("default".to_owned());
        } else {
            named.push((pair[0].to_owned(), pair[1].to_owned()));
        }
    }
    let icon = if app_icon.is_empty() {
        text("image-path")
    } else {
        app_icon.clone()
    };
    let urgency = match hint("urgency") {
        Some(Value::Byte(byte)) => Urgency::of(*byte),
        _ => Urgency::Normal,
    };
    let app_id = appointed(told(), text("desktop-entry").trim_end_matches(".desktop"))?;
    let notification = Notification {
        id: 0,
        app_name: app_name.clone(),
        app_id,
        summary: summary.clone(),
        body: body.clone(),
        icon,
        default_action,
        actions: named,
        urgency,
        resident: flag("resident"),
        transient: flag("transient"),
        time_us: 0,
        unread: false,
        origin: Origin::Freedesktop {
            sender: Some(sender.to_owned()),
        },
    };
    let (id, changes) = store.add(notification, *replaces, time_us);
    Ok((vec![id.into()], changes))
}

/// `CloseNotification(id)`: only its own sender's.
fn close_notification(store: &mut Store, arguments: &[Value], sender: &str) -> Outcome {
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
fn add_notification(
    store: &mut Store,
    arguments: &[Value],
    sender: &str,
    told: impl FnOnce() -> Result<Caller, caller::Error>,
    time_us: i64,
) -> Outcome {
    let [
        Value::String(app_id),
        Value::String(gtk_id),
        Value::Array(fields),
    ] = arguments
    else {
        return Err(Refusal::InvalidArgs);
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
    let app_id = appointed(told(), app_id)?;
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
fn remove_notification(store: &mut Store, arguments: &[Value], sender: &str) -> Outcome {
    let [Value::String(app_id), Value::String(gtk_id)] = arguments else {
        return Err(Refusal::InvalidArgs);
    };
    let changes = store
        .gtk(sender, app_id, gtk_id)
        .map_or_default(|id| store.close(id, Reason::Closed));
    Ok((Vec::new(), changes))
}

/// `Invoke(id, action, activation_token)`: the default action where
/// `action` is empty; `activation_token` the compositor's token for the
/// person's act, none where it is empty.
fn invoke(store: &mut Store, arguments: &[Value]) -> Outcome {
    let [
        Value::Uint32(id),
        Value::String(action),
        Value::String(activation_token),
    ] = arguments
    else {
        return Err(Refusal::InvalidArgs);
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
        _ => Err(Refusal::InvalidArgs),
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

/// The messages `change` sends; the shell's signals to `shell`, where a
/// connection owns [`SHELL`].
fn announced(store: &Store, change: Change, shell: Option<&str>) -> Vec<Message> {
    let mut messages = Vec::new();
    match change {
        Change::Shown {
            notification,
            banner,
        } => {
            messages.extend(shell_signal(
                shell,
                "Added",
                vec![described(&notification), banner.into()],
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
                    "NotificationClosed",
                    vec![notification.id.into(), (reason as u32).into()],
                ));
            }
            messages.extend(shell_signal(shell, "Removed", vec![notification.id.into()]));
        }
        Change::State => {
            messages.extend(shell_signal(
                shell,
                "StateChanged",
                vec![store.do_not_disturb().into(), store.unread().into()],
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
                        "ActivationToken",
                        vec![notification.id.into(), token.as_str().into()],
                    ));
                }
                messages.extend(to_sender(
                    sender,
                    "ActionInvoked",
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

/// A signal of the shell's interface, to `shell` alone; none where nobody
/// owns [`SHELL`].
fn shell_signal(shell: Option<&str>, member: &str, body: Vec<Value>) -> Option<Message> {
    let shell = shell?;
    Message::signal(PATH, INTERFACE, member)
        .and_then(|signal| signal.with_destination(shell))
        .and_then(|signal| signal.with_body(body))
        .ok()
}

/// A signal of the specification's interface, to `sender` alone.
fn to_sender(sender: &str, member: &str, body: Vec<Value>) -> Option<Message> {
    Message::signal(FREEDESKTOP_PATH, FREEDESKTOP, member)
        .and_then(|signal| signal.with_destination(sender))
        .and_then(|signal| signal.with_body(body))
        .ok()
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

/// The notifications as the shell's `List` returns them.
fn listed(items: Vec<Value>) -> Value {
    Array::new(described_type(), items).map_or(Value::Boolean(false), Value::from)
}

/// A notification as the shell's interface carries it,
/// `(usssssyxbasas)`: its number, application, name, summary, body, icon,
/// urgency, time, whether it is unread, and its actions' keys and labels.
fn described(kept: &Notification) -> Value {
    let strings = |items: Vec<&str>| {
        Array::new(Type::String, items.into_iter().map(Value::from).collect())
            .map_or(Value::Boolean(false), Value::from)
    };
    Value::Struct(vec![
        kept.id.into(),
        kept.app_id.as_str().into(),
        kept.app_name.as_str().into(),
        kept.summary.as_str().into(),
        kept.body.as_str().into(),
        kept.icon.as_str().into(),
        kept.urgency.byte().into(),
        kept.time_us.into(),
        kept.unread.into(),
        strings(kept.actions.iter().map(|(key, _)| key.as_str()).collect()),
        strings(
            kept.actions
                .iter()
                .map(|(_, label)| label.as_str())
                .collect(),
        ),
    ])
}

/// The type of [`described`]'s value.
fn described_type() -> Type {
    Type::Struct(vec![
        Type::Uint32,
        Type::String,
        Type::String,
        Type::String,
        Type::String,
        Type::String,
        Type::Byte,
        Type::Int64,
        Type::Boolean,
        Type::Array(Box::new(Type::String)),
        Type::Array(Box::new(Type::String)),
    ])
}
