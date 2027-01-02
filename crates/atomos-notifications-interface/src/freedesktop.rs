// SPDX-License-Identifier: Apache-2.0

//! The Desktop Notifications Specification's `org.freedesktop.Notifications`
//! at `/org/freedesktop/Notifications` ([`DESCRIBED`]), under the name of
//! the same words: `Notify`, `CloseNotification`, `GetCapabilities` and
//! `GetServerInformation`, and the signals `NotificationClosed`,
//! `ActionInvoked` and `ActivationToken`. A notification's call is
//! written and read here once ([`Notify`]), with the hints the daemon
//! reads ([`Hints`]).

use atomos_dbus::description::{Argument, Interface, Method, Signal};
use atomos_dbus::message::{self, Message};
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};

use crate::Malformed;

/// The specification's name and interface.
pub const NAME: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.Notifications");

/// Its object.
pub const PATH: &str = "/org/freedesktop/Notifications";

/// `Notify`.
pub const NOTIFY: Method = Method::new(
    "Notify",
    &[
        Argument::new("app_name", "s"),
        Argument::new("replaces_id", "u"),
        Argument::new("app_icon", "s"),
        Argument::new("summary", "s"),
        Argument::new("body", "s"),
        Argument::new("actions", "as"),
        Argument::new("hints", "a{sv}"),
        Argument::new("expire_timeout", "i"),
    ],
    &[Argument::new("id", "u")],
);

/// `CloseNotification`.
pub const CLOSE_NOTIFICATION: Method =
    Method::new("CloseNotification", &[Argument::new("id", "u")], &[]);

/// `GetCapabilities`.
pub const GET_CAPABILITIES: Method = Method::new(
    "GetCapabilities",
    &[],
    &[Argument::new("capabilities", "as")],
);

/// `GetServerInformation`.
pub const GET_SERVER_INFORMATION: Method = Method::new(
    "GetServerInformation",
    &[],
    &[
        Argument::new("name", "s"),
        Argument::new("vendor", "s"),
        Argument::new("version", "s"),
        Argument::new("spec_version", "s"),
    ],
);

/// `NotificationClosed`.
pub const NOTIFICATION_CLOSED: Signal = Signal::new(
    "NotificationClosed",
    &[Argument::new("id", "u"), Argument::new("reason", "u")],
);

/// `ActionInvoked`.
pub const ACTION_INVOKED: Signal = Signal::new(
    "ActionInvoked",
    &[Argument::new("id", "u"), Argument::new("action_key", "s")],
);

/// `ActivationToken`, which 1.2 sends right before an `ActionInvoked`.
pub const ACTIVATION_TOKEN: Signal = Signal::new(
    "ActivationToken",
    &[
        Argument::new("id", "u"),
        Argument::new("activation_token", "s"),
    ],
);

/// The interface, as the daemon serves it.
pub const DESCRIBED: Interface = Interface::new(
    NAME,
    &[
        NOTIFY,
        CLOSE_NOTIFICATION,
        GET_CAPABILITIES,
        GET_SERVER_INFORMATION,
    ],
    &[NOTIFICATION_CLOSED, ACTION_INVOKED, ACTIVATION_TOKEN],
    &[],
);

/// The key of the action a notification's body itself stands for.
pub const DEFAULT_ACTION: &str = "default";

/// The expiry that leaves the time a notification shows to the daemon.
pub const DAEMON_S_EXPIRY: i32 = -1;

/// How urgent a notification is: the `urgency` hint's byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Urgency {
    /// 0.
    Low,
    /// 1, where a sender says nothing.
    #[default]
    Normal,
    /// 2: shown through Do Not Disturb.
    Critical,
}

impl Urgency {
    /// Every one, from the least to the most.
    pub const ALL: [Self; 3] = [Self::Low, Self::Normal, Self::Critical];

    /// The urgency of the hint's byte; above 2 is critical.
    #[must_use]
    pub const fn of(byte: u8) -> Self {
        match byte {
            0 => Self::Low,
            1 => Self::Normal,
            _ => Self::Critical,
        }
    }

    /// The hint's byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Low => 0,
            Self::Normal => 1,
            Self::Critical => 2,
        }
    }
}

/// The hints of a notification the daemon reads; a hint of another name,
/// or of another type than the specification's, is passed over.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hints {
    /// `urgency` (`y`).
    pub urgency: Option<Urgency>,
    /// `category` (`s`).
    pub category: Option<String>,
    /// `desktop-entry` (`s`): the sending app's desktop entry, without
    /// `.desktop`, as the specification asks.
    pub desktop_entry: Option<String>,
    /// `image-path` (`s`).
    pub image_path: Option<String>,
    /// `resident` (`b`): kept after its action is invoked.
    pub resident: bool,
    /// `transient` (`b`): not kept once shown.
    pub transient: bool,
}

impl Hints {
    /// The hints `dictionary` (`a{sv}`) gives.
    #[must_use]
    pub fn read(dictionary: &Array) -> Self {
        let hint = |key: &str| dictionary.entry(key).and_then(Value::variant);
        let text = |key: &str| hint(key).and_then(Value::string).map(str::to_owned);
        let flag = |key: &str| hint(key).and_then(Value::boolean).unwrap_or(false);
        Self {
            urgency: hint("urgency").and_then(Value::byte).map(Urgency::of),
            category: text("category"),
            desktop_entry: text("desktop-entry"),
            image_path: text("image-path"),
            resident: flag("resident"),
            transient: flag("transient"),
        }
    }

    /// The hints as the call carries them: those that say something.
    #[must_use]
    pub fn dictionary(&self) -> Array {
        let texts = [
            ("category", &self.category),
            ("desktop-entry", &self.desktop_entry),
            ("image-path", &self.image_path),
        ];
        let urgency = self
            .urgency
            .map(|urgency| ("urgency".to_owned(), Value::Byte(urgency.byte())));
        let texts = texts.into_iter().filter_map(|(key, text)| {
            text.as_deref()
                .map(|text| (key.to_owned(), Value::from(text)))
        });
        let flags = [("resident", self.resident), ("transient", self.transient)]
            .into_iter()
            .filter(|(_, set)| *set)
            .map(|(key, set)| (key.to_owned(), Value::Boolean(set)));
        Array::variant_dictionary(urgency.into_iter().chain(texts).chain(flags))
    }
}

/// A notification, as `Notify` carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notify {
    /// The name of the app it is shown under.
    pub app_name: String,
    /// The notification it replaces, 0 for none.
    pub replaces_id: u32,
    /// Its icon's name or path.
    pub app_icon: String,
    /// Its summary.
    pub summary: String,
    /// Its body.
    pub body: String,
    /// Its actions, each its key and its label; [`DEFAULT_ACTION`]'s is
    /// the body's.
    pub actions: Vec<(String, String)>,
    /// Its hints.
    pub hints: Hints,
    /// How long it shows, in milliseconds: 0 until it is closed,
    /// [`DAEMON_S_EXPIRY`] as the daemon decides.
    pub expire_timeout: i32,
}

impl Default for Notify {
    fn default() -> Self {
        Self {
            app_name: String::new(),
            replaces_id: 0,
            app_icon: String::new(),
            summary: String::new(),
            body: String::new(),
            actions: Vec::new(),
            hints: Hints::default(),
            expire_timeout: DAEMON_S_EXPIRY,
        }
    }
}

impl Notify {
    /// The call that shows it.
    ///
    /// # Errors
    ///
    /// None in practice: every name in it is fixed.
    pub fn call(&self) -> Result<Message, message::Error> {
        let actions = self
            .actions
            .iter()
            .flat_map(|(key, label)| [key.clone(), label.clone()])
            .collect();
        Message::method_call(PATH, NOTIFY.name())?
            .with_interface(NAME)?
            .with_destination(NAME.word())?
            .with_body(vec![
                self.app_name.as_str().into(),
                self.replaces_id.into(),
                self.app_icon.as_str().into(),
                self.summary.as_str().into(),
                self.body.as_str().into(),
                Array::of_strings(actions).into(),
                self.hints.dictionary().into(),
                self.expire_timeout.into(),
            ])
    }

    /// The notification a call's `arguments` carry, where they are
    /// `Notify`'s: actions in pairs, an odd key at their end passed over.
    ///
    /// # Errors
    ///
    /// [`Malformed::Value`] for arguments of another signature.
    pub fn read(arguments: &[Value]) -> Result<Self, Malformed> {
        let [
            Value::String(app_name),
            Value::Uint32(replaces_id),
            Value::String(app_icon),
            Value::String(summary),
            Value::String(body),
            Value::Array(actions),
            Value::Array(hints),
            Value::Int32(expire_timeout),
        ] = arguments
        else {
            return Err(Malformed::Value("susssasa{sv}i"));
        };
        let words: Vec<&str> = actions.items().iter().filter_map(Value::string).collect();
        Ok(Self {
            app_name: app_name.clone(),
            replaces_id: *replaces_id,
            app_icon: app_icon.clone(),
            summary: summary.clone(),
            body: body.clone(),
            actions: words
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[key, label]| ((*key).to_owned(), (*label).to_owned()))
                .collect(),
            hints: Hints::read(hints),
            expire_timeout: *expire_timeout,
        })
    }
}

/// The id of the notification shown, as the daemon's answer to `Notify`
/// says.
///
/// # Errors
///
/// [`Malformed`] for a refusal or an answer of another signature than
/// `u`.
pub fn notified(answer: &Message) -> Result<u32, Malformed> {
    // The signature holds one uint32.
    Ok(answer
        .returned("u")?
        .iter()
        .find_map(Value::uint32)
        .unwrap_or_default())
}

/// The call that closes the notification `id`.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn close(id: u32) -> Result<Message, message::Error> {
    Message::method_call(PATH, CLOSE_NOTIFICATION.name())?
        .with_interface(NAME)?
        .with_destination(NAME.word())?
        .with_body(vec![id.into()])
}

/// A signal of the interface, `signal` carrying `body`, to `sender` alone:
/// what the specification sends of a notification its sender sent.
///
/// # Errors
///
/// [`message::Error`] for a sender that is no bus name.
pub fn to_sender(
    sender: &str,
    signal: &Signal,
    body: Vec<Value>,
) -> Result<Message, message::Error> {
    Message::signal(PATH, NAME, signal.name())?
        .with_destination(sender)?
        .with_body(body)
}

#[cfg(test)]
mod tests {
    //! A notification's call written and read back, and its hints.

    use std::num::NonZeroU32;

    use atomos_dbus::description::Object;
    use atomos_dbus::message::Message;
    use atomos_dbus::value::{Array, Value};
    use proptest::prelude::*;

    use super::{ACTION_INVOKED, DESCRIBED, Hints, Notify, Urgency, close, notified, to_sender};
    use crate::Malformed;

    fn hints() -> impl Strategy<Value = Hints> {
        (
            proptest::option::of(proptest::sample::select(Urgency::ALL.to_vec())),
            proptest::option::of("\\PC{0,8}"),
            proptest::option::of("[a-z.]{0,12}"),
            proptest::option::of("\\PC{0,8}"),
            any::<bool>(),
            any::<bool>(),
        )
            .prop_map(
                |(urgency, category, desktop_entry, image_path, resident, transient)| Hints {
                    urgency,
                    category,
                    desktop_entry,
                    image_path,
                    resident,
                    transient,
                },
            )
    }

    #[test]
    fn the_description_is_the_specification_s() {
        // Technique: example. Oracle: the Desktop Notifications
        // Specification 1.2's interface.
        let object = Object::new(&[&DESCRIBED])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for written in [
            "<interface name=\"org.freedesktop.Notifications\">",
            "<arg name=\"hints\" type=\"a{sv}\" direction=\"in\"/>",
            "<signal name=\"ActivationToken\">",
        ] {
            assert!(object.document().contains(written), "{}", object.document());
        }
    }

    #[test]
    fn an_urgency_above_critical_is_critical_and_a_hint_of_another_type_is_passed_over() {
        // Technique: boundary. Oracle: the specification's urgency levels,
        // and its hints' types.
        assert_eq!(
            Urgency::ALL.map(|urgency| Urgency::of(urgency.byte())),
            Urgency::ALL
        );
        assert_eq!(Urgency::of(3), Urgency::Critical);
        let hints = Array::variant_dictionary([
            ("urgency".to_owned(), Value::Uint32(2)),
            ("transient".to_owned(), "yes".into()),
            ("x-other".to_owned(), true.into()),
        ]);
        assert_eq!(Hints::read(&hints), Hints::default());
    }

    #[test]
    fn a_call_of_another_signature_is_no_notification() {
        // Technique: breaker. Oracle: Notify's signature.
        assert_eq!(
            Notify::read(&["Power".into()]),
            Err(Malformed::Value("susssasa{sv}i"))
        );
        let closed = close(7).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(closed.body().ok(), Some(&[Value::Uint32(7)][..]));
        let told = to_sender(
            ":1.4",
            &ACTION_INVOKED,
            vec![7_u32.into(), "default".into()],
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            told.destination().map(ToString::to_string).as_deref(),
            Some(":1.4")
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R21.2. Technique: property. Oracle: invariant.
        ///
        /// Any notification is read by the daemon as it was made, and the
        /// id the daemon answers is read as it was answered.
        #[test]
        fn any_notification_is_read_as_it_was_made(
            app_name in "\\PC{0,8}",
            replaces_id in any::<u32>(),
            summary in "\\PC{0,16}",
            body in "\\PC{0,16}",
            actions in proptest::collection::vec(("[a-z]{1,6}", "\\PC{0,6}"), 0..3),
            hints in hints(),
            expire_timeout in any::<i32>(),
            id in any::<u32>(),
        ) {
            let notice = Notify {
                app_name,
                replaces_id,
                app_icon: String::new(),
                summary,
                body,
                actions,
                hints,
                expire_timeout,
            };
            let call = notice.call().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            prop_assert_eq!(Notify::read(call.body().unwrap_or_default()), Ok(notice));
            let answer = call
                .encode(NonZeroU32::MIN)
                .and_then(|bytes| Message::read(&bytes))
                .and_then(|sent| Message::method_return(&sent))
                .and_then(|answer| answer.with_body(vec![id.into()]))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            prop_assert_eq!(notified(&answer), Ok(id));
        }
    }
}
