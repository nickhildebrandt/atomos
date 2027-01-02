// SPDX-License-Identifier: Apache-2.0

//! The daemon's own `de.ts13.atomos.Notifications1` at
//! `/de/ts13/atomos/Notifications1` ([`DESCRIBED`]), under the name of the
//! same words: what the shell's UI asks -- the list, the state, a
//! notification dismissed, opened or its banner gone, Do Not Disturb,
//! everything read -- and the signals it follows: `Added`, `Removed` and
//! `StateChanged`. The daemon answers the connection that owns [`SHELL`]
//! alone, and sends its signals to that connection by name.
//!
//! A notification is carried as `(usssssyxbasas)` ([`Shown`]): its
//! number, application, name, summary, body, icon, urgency, time, whether
//! it is unread, and its actions' keys and labels.

use atomos_dbus::description::{Argument, Interface, Method, Signal};
use atomos_dbus::message::{self, Message};
use atomos_dbus::value::{self, Array, Value};
use atomos_namespace::ReverseDomainName;

use crate::Malformed;
use crate::freedesktop::Urgency;

/// The daemon's name for the shell, which is its interface's too.
pub const NAME: ReverseDomainName = atomos_namespace::name!("Notifications1");

/// Its object.
pub const PATH: &str = atomos_namespace::reverse_domain_path!("Notifications1");

/// The name the shell's UI owns on the bus: its owner alone is answered on
/// [`NAME`] and hears its signals.
pub const SHELL: ReverseDomainName = atomos_namespace::name!("DesktopShell");

/// A notification's signature, as [`Shown`] is carried.
pub const SHOWN: &str = "(usssssyxbasas)";

/// `List`.
pub const LIST: Method = Method::new(
    "List",
    &[],
    &[Argument::new("notifications", "a(usssssyxbasas)")],
);

/// `State`.
pub const STATE: Method = Method::new(
    "State",
    &[],
    &[
        Argument::new("do_not_disturb", "b"),
        Argument::new("unread", "u"),
    ],
);

/// `Dismiss`.
pub const DISMISS: Method = Method::new("Dismiss", &[Argument::new("id", "u")], &[]);

/// `BannerDone`.
pub const BANNER_DONE: Method = Method::new("BannerDone", &[Argument::new("id", "u")], &[]);

/// `Invoke`.
pub const INVOKE: Method = Method::new(
    "Invoke",
    &[
        Argument::new("id", "u"),
        Argument::new("action", "s"),
        Argument::new("activation_token", "s"),
    ],
    &[],
);

/// `SetDoNotDisturb`.
pub const SET_DO_NOT_DISTURB: Method =
    Method::new("SetDoNotDisturb", &[Argument::new("on", "b")], &[]);

/// `MarkRead`.
pub const MARK_READ: Method = Method::new("MarkRead", &[], &[]);

/// `Added`.
pub const ADDED: Signal = Signal::new(
    "Added",
    &[
        Argument::new("notification", SHOWN),
        Argument::new("banner", "b"),
    ],
);

/// `Removed`.
pub const REMOVED: Signal = Signal::new("Removed", &[Argument::new("id", "u")]);

/// `StateChanged`.
pub const STATE_CHANGED: Signal = Signal::new(
    "StateChanged",
    &[
        Argument::new("do_not_disturb", "b"),
        Argument::new("unread", "u"),
    ],
);

/// The interface, as the daemon serves it.
pub const DESCRIBED: Interface = Interface::new(
    NAME,
    &[
        LIST,
        STATE,
        DISMISS,
        BANNER_DONE,
        INVOKE,
        SET_DO_NOT_DISTURB,
        MARK_READ,
    ],
    &[ADDED, REMOVED, STATE_CHANGED],
    &[],
);

/// A notification, as the shell is shown it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Shown {
    /// Its number.
    pub id: u32,
    /// The app it is of.
    pub app_id: String,
    /// The name of the app it is shown under.
    pub app_name: String,
    /// Its summary.
    pub summary: String,
    /// Its body.
    pub body: String,
    /// Its icon's name or path.
    pub icon: String,
    /// How urgent it is.
    pub urgency: Urgency,
    /// When it came, in microseconds of the realtime clock.
    pub time_us: i64,
    /// Whether it is unread.
    pub unread: bool,
    /// Its actions, each its key and its label.
    pub actions: Vec<(String, String)>,
}

impl Shown {
    /// It as the bus carries it: [`SHOWN`].
    #[must_use]
    pub fn value(&self) -> Value {
        let (keys, labels): (Vec<String>, Vec<String>) = self.actions.iter().cloned().unzip();
        Value::Struct(vec![
            self.id.into(),
            self.app_id.as_str().into(),
            self.app_name.as_str().into(),
            self.summary.as_str().into(),
            self.body.as_str().into(),
            self.icon.as_str().into(),
            self.urgency.byte().into(),
            self.time_us.into(),
            self.unread.into(),
            Array::of_strings(keys).into(),
            Array::of_strings(labels).into(),
        ])
    }

    /// The notification `value` carries: its actions paired key by label,
    /// the longer list's rest passed over.
    ///
    /// # Errors
    ///
    /// [`Malformed::Value`] for a value of another signature than
    /// [`SHOWN`].
    pub fn read(value: &Value) -> Result<Self, Malformed> {
        let Some(
            [
                Value::Uint32(id),
                Value::String(app_id),
                Value::String(app_name),
                Value::String(summary),
                Value::String(body),
                Value::String(icon),
                Value::Byte(urgency),
                Value::Int64(time_us),
                Value::Boolean(unread),
                Value::Array(keys),
                Value::Array(labels),
            ],
        ) = value.fields()
        else {
            return Err(Malformed::Value(SHOWN));
        };
        let words = |array: &Array| -> Vec<String> {
            array
                .items()
                .iter()
                .filter_map(Value::string)
                .map(str::to_owned)
                .collect()
        };
        Ok(Self {
            id: *id,
            app_id: app_id.clone(),
            app_name: app_name.clone(),
            summary: summary.clone(),
            body: body.clone(),
            icon: icon.clone(),
            urgency: Urgency::of(*urgency),
            time_us: *time_us,
            unread: *unread,
            actions: words(keys).into_iter().zip(words(labels)).collect(),
        })
    }
}

/// `shown` as `List` answers them: `a(usssssyxbasas)`.
///
/// # Errors
///
/// None in practice: every element is of [`SHOWN`]'s type.
pub fn listed(shown: &[Shown]) -> Result<Array, value::Error> {
    // Every notification's value is of one type, an empty one's too.
    let element = Shown::default().value().type_of();
    Array::new(element, shown.iter().map(Shown::value).collect())
}

/// The notifications `answer`, `List`'s, says.
///
/// # Errors
///
/// [`Malformed`] for a refusal or an answer of another signature.
pub fn read_list(answer: &Message) -> Result<Vec<Shown>, Malformed> {
    answer
        .returned("a(usssssyxbasas)")?
        .iter()
        .filter_map(Value::array)
        .flat_map(Array::items)
        .map(Shown::read)
        .collect()
}

/// Do Not Disturb and the count of unread notifications, as `State`
/// answers them and `StateChanged` tells them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct State {
    /// Whether Do Not Disturb is on.
    pub do_not_disturb: bool,
    /// How many notifications are unread.
    pub unread: u32,
}

impl State {
    /// It as the bus carries it: `bu`.
    #[must_use]
    pub fn values(self) -> Vec<Value> {
        vec![self.do_not_disturb.into(), self.unread.into()]
    }

    /// The state `values`, `State`'s answer's or `StateChanged`'s, say.
    ///
    /// # Errors
    ///
    /// [`Malformed::Value`] for values of another signature than `bu`.
    pub fn read(values: &[Value]) -> Result<Self, Malformed> {
        match values {
            [Value::Boolean(do_not_disturb), Value::Uint32(unread)] => Ok(Self {
                do_not_disturb: *do_not_disturb,
                unread: *unread,
            }),
            _ => Err(Malformed::Value("bu")),
        }
    }
}

/// The call of `method` with `arguments`, to the daemon.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn call(method: &Method, arguments: Vec<Value>) -> Result<Message, message::Error> {
    Message::method_call(PATH, method.name())?
        .with_interface(NAME)?
        .with_destination(NAME.word())?
        .with_body(arguments)
}

/// The signal `signal` carrying `body`, to the shell's connection
/// `shell` alone.
///
/// # Errors
///
/// [`message::Error`] for a connection's name that is no bus name.
pub fn to_shell(shell: &str, signal: &Signal, body: Vec<Value>) -> Result<Message, message::Error> {
    Message::signal(PATH, NAME, signal.name())?
        .with_destination(shell)?
        .with_body(body)
}

#[cfg(test)]
mod tests {
    //! The shell's notifications and state written and read back.

    use std::num::NonZeroU32;

    use atomos_dbus::description::Object;
    use atomos_dbus::message::Message;
    use atomos_dbus::value::Value;
    use proptest::prelude::*;

    use super::{
        DESCRIBED, SET_DO_NOT_DISTURB, STATE_CHANGED, Shown, State, call, listed, read_list,
        to_shell,
    };
    use crate::Malformed;
    use crate::freedesktop::Urgency;

    fn shown() -> impl Strategy<Value = Shown> {
        (
            any::<u32>(),
            (
                "[a-z.]{0,12}",
                "\\PC{0,8}",
                "\\PC{0,12}",
                "\\PC{0,12}",
                "\\PC{0,8}",
            ),
            proptest::sample::select(Urgency::ALL.to_vec()),
            any::<i64>(),
            any::<bool>(),
            proptest::collection::vec(("[a-z]{1,6}", "\\PC{0,6}"), 0..3),
        )
            .prop_map(
                |(
                    id,
                    (app_id, app_name, summary, body, icon),
                    urgency,
                    time_us,
                    unread,
                    actions,
                )| {
                    Shown {
                        id,
                        app_id,
                        app_name,
                        summary,
                        body,
                        icon,
                        urgency,
                        time_us,
                        unread,
                        actions,
                    }
                },
            )
    }

    #[test]
    fn the_description_is_the_daemon_s_interface_for_the_shell() {
        // Technique: example. Oracle: the D-Bus Specification's grammars,
        // held by atomos-dbus's description.
        let object = Object::new(&[&DESCRIBED])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for written in [
            "<interface name=\"de.ts13.atomos.Notifications1\">",
            "<arg name=\"notifications\" type=\"a(usssssyxbasas)\" direction=\"out\"/>",
            "<signal name=\"StateChanged\">",
        ] {
            assert!(object.document().contains(written), "{}", object.document());
        }
    }

    #[test]
    fn values_of_another_signature_are_no_state_and_no_notification() {
        // Technique: breaker. Oracle: the signatures described.
        assert_eq!(State::read(&[true.into()]), Err(Malformed::Value("bu")));
        assert_eq!(
            Shown::read(&Value::Uint32(1)),
            Err(Malformed::Value(super::SHOWN))
        );
        assert_eq!(Shown::default().value().type_of().to_string(), super::SHOWN);
        let asked = call(&SET_DO_NOT_DISTURB, vec![true.into()])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(asked.body().ok(), Some(&[Value::Boolean(true)][..]));
        let told = to_shell(":1.9", &STATE_CHANGED, State::default().values())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            told.body().ok().map(State::read),
            Some(Ok(State::default()))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R21.2. Technique: property. Oracle: invariant.
        ///
        /// Any list of notifications and any state the daemon answers is
        /// read by the shell as it was answered.
        #[test]
        fn any_list_and_state_are_read_as_they_were_answered(
            shown in proptest::collection::vec(shown(), 0..4),
            do_not_disturb in any::<bool>(),
            unread in any::<u32>(),
        ) {
            let asked = call(&super::LIST, Vec::new())
                .and_then(|asked| asked.encode(NonZeroU32::MIN))
                .and_then(|bytes| Message::read(&bytes))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let all = listed(&shown).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let answer = Message::method_return(&asked)
                .and_then(|answer| answer.with_body(vec![all.into()]))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            prop_assert_eq!(read_list(&answer), Ok(shown));
            let state = State { do_not_disturb, unread };
            prop_assert_eq!(State::read(&state.values()), Ok(state));
        }
    }
}
