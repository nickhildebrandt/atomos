// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-settings-daemon`: `plugins/power/gsd-power-manager.c`; ported to Rust, the low
//! battery's notice the one at 20 % and saying the power saver is on.
//!
//! The settings daemon's notifications (decision 0215), as the
//! freedesktop Desktop Notifications Specification 1.3 asks them of the
//! session's server (`org.freedesktop.Notifications`, rulebook R21.2):
//! GNOME's words, icons, urgencies and timeouts, ported from
//! gnome-settings-daemon's power plugin (`engine_charge_low`,
//! `engine_charge_critical`, `engine_charge_action`,
//! `show_sleep_warning`, `create_notification`).
//!
//! | Notice | Summary | Urgency | Shown for |
//! | --- | --- | --- | --- |
//! | low battery | Low Battery | normal | 30 s, transient |
//! | critical | Battery Almost Empty | critical | until withdrawn |
//! | empty | Battery is Empty | critical | until withdrawn |
//! | suspend | Automatic Suspend | critical | until withdrawn |
//!
//! One departs from GNOME's words, for the truth: **the low battery's is
//! the one notice at 20 %.** The power service places power-saver there
//! (`lowBattery`, its decision 0202) and shows nothing of its own (roadmap
//! M12.69); this notice says it -- "Power Saver is on" -- so that the
//! person reads one notification, not two.
//!
//! **The empty battery's says GNOME's words**, "This device is about to
//! shutdown", as `UPower`'s action made them true for GNOME: it is shown
//! exactly while the power service powers the machine off (`poweringOff`,
//! roadmap M22.73), and replaced by the lower level's notice where the
//! service calls the power-off off.
//!
//! Each slot ([`crate::state::Slot`]) shows one notification at a time:
//! the next replaces it by its id (`replaces_id`), and a withdrawal closes
//! it (`CloseNotification`). Critical urgency shows through Do Not Disturb
//! (R21.3). The texts are English until the daemon's catalogue comes
//! (roadmap M22.72), as the Clocks' alarm service's are (Q-540 (d)).

use atomos_dbus::message::{self, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{self, Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_quantity_notation::{Notation, Share};

use crate::state::Notice;

/// The notification server's name on the session bus, and its interface.
pub const SERVER: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.Notifications");

/// Its object.
pub const SERVER_PATH: &str = "/org/freedesktop/Notifications";

/// The name the notifications are shown under (GNOME's `_("Power")`).
pub const APPLICATION: &str = "Power";

/// How long a low battery's notification shows, in milliseconds
/// (`GSD_POWER_MANAGER_NOTIFY_TIMEOUT_LONG`).
pub const SHOWN_LONG: i32 = 30_000;

/// Why a call could not be made.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A message that breaks the protocol.
    #[error("the call breaks the protocol")]
    Message(#[from] message::Error),
    /// A value that breaks its type.
    #[error("a value of the call breaks its type")]
    Value(#[from] value::Error),
}

/// The specification's urgencies.
const NORMAL: u8 = 1;
const CRITICAL: u8 = 2;

/// What a notice says, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    /// Its summary.
    pub summary: &'static str,
    /// Its body.
    pub body: String,
    /// Its icon's name, where it has one.
    pub icon: Option<&'static str>,
    /// Whether it is critical.
    pub critical: bool,
    /// How long it shows, in milliseconds; nought for until withdrawn.
    pub timeout: i32,
}

/// What `notice` says.
#[must_use]
pub fn text(notice: Notice) -> Text {
    match notice {
        Notice::Low { percent, saver } => {
            // The charge by the one writer of a share (§5d rule 55), in
            // English as the notice's words are.
            let charge = Share::whole(f64::from(percent)).written(&Notation::ENGLISH);
            Text {
                summary: "Low Battery",
                body: if saver {
                    format!("{charge} battery remaining. Power Saver is on.")
                } else {
                    format!("{charge} battery remaining")
                },
                icon: Some("battery-low-symbolic"),
                critical: false,
                timeout: SHOWN_LONG,
            }
        }
        Notice::Critical => Text {
            summary: "Battery Almost Empty",
            body: "Connect power now".to_owned(),
            icon: Some("battery-caution-symbolic"),
            critical: true,
            timeout: 0,
        },
        Notice::Empty => Text {
            summary: "Battery is Empty",
            body: "This device is about to shutdown".to_owned(),
            icon: Some("battery-action-symbolic"),
            critical: true,
            timeout: 0,
        },
        Notice::Suspending => Text {
            summary: "Automatic Suspend",
            body: "Suspending soon because of inactivity".to_owned(),
            icon: None,
            critical: true,
            timeout: 0,
        },
    }
}

/// The server's `Notify` of `notice`, in place of the notification `replaces`
/// (nought for none).
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn notify(notice: Notice, replaces: u32) -> Result<Message, Error> {
    let text = text(notice);
    let mut hints = vec![
        (
            Value::from("urgency"),
            Value::Variant(Box::new(Value::Byte(if text.critical {
                CRITICAL
            } else {
                NORMAL
            }))),
        ),
        (
            Value::from("category"),
            Value::Variant(Box::new("device".into())),
        ),
    ];
    if let Some(icon) = text.icon {
        hints.push((
            Value::from("image-path"),
            Value::Variant(Box::new(icon.into())),
        ));
    }
    if !text.critical {
        hints.push((
            Value::from("transient"),
            Value::Variant(Box::new(true.into())),
        ));
    }
    let hints = Array::dictionary(Type::String, Type::Variant, hints)?;
    let actions = Array::new(Type::String, Vec::new())?;
    let body = vec![
        APPLICATION.into(),
        replaces.into(),
        text.icon.unwrap_or_default().into(),
        text.summary.into(),
        text.body.into(),
        actions.into(),
        hints.into(),
        text.timeout.into(),
    ];
    let call = Message::method_call(SERVER_PATH, "Notify")?
        .with_interface(SERVER)?
        .with_destination(SERVER.word())?
        .with_body(body)?;
    Ok(call)
}

/// The server's `CloseNotification` of the notification `id`.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn close(id: u32) -> Result<Message, message::Error> {
    Message::method_call(SERVER_PATH, "CloseNotification")?
        .with_interface(SERVER)?
        .with_destination(SERVER.word())?
        .with_body(vec![id.into()])
}

/// The id a `Notify` answered with, out of its answer.
#[must_use]
pub fn id(answer: &Message) -> Option<u32> {
    answer.body().ok()?.first()?.uint32()
}

#[cfg(test)]
mod tests {
    //! Each notice's words and hints, as GNOME's, and the calls made of
    //! them.

    use atomos_dbus::message::Message;
    use atomos_dbus::value::Value;

    use super::{SHOWN_LONG, Text, close, id, notify, text};
    use crate::state::Notice;

    #[test]
    fn each_notice_says_gnome_s_words() {
        assert_eq!(
            text(Notice::Low {
                percent: 17,
                saver: false
            }),
            Text {
                summary: "Low Battery",
                body: "17% battery remaining".to_owned(),
                icon: Some("battery-low-symbolic"),
                critical: false,
                timeout: SHOWN_LONG,
            }
        );
        // Power-saver placed for the low battery is said in the one notice.
        assert_eq!(
            text(Notice::Low {
                percent: 20,
                saver: true
            })
            .body,
            "20% battery remaining. Power Saver is on."
        );
        assert_eq!(text(Notice::Critical).body, "Connect power now");
        // Shown while the power service powers the machine off (roadmap
        // M22.73): GNOME's words for its power-off, true here too.
        let empty = text(Notice::Empty);
        assert_eq!(
            (empty.summary, empty.body.as_str()),
            ("Battery is Empty", "This device is about to shutdown")
        );
        let suspending = text(Notice::Suspending);
        assert_eq!(
            (
                suspending.summary,
                suspending.icon,
                suspending.critical,
                suspending.timeout
            ),
            ("Automatic Suspend", None, true, 0)
        );
    }

    #[test]
    fn notify_carries_the_specification_s_arguments_and_hints() {
        let call = notify(
            Notice::Low {
                percent: 9,
                saver: false,
            },
            4,
        )
        .expect("a call");
        assert_eq!(call.signature().to_string(), "susssasa{sv}i");
        let body = call.body().expect("its body");
        assert_eq!(body[0], Value::from("Power"));
        assert_eq!(body[1], Value::from(4_u32));
        assert_eq!(body[3], Value::from("Low Battery"));
        let hints = body[6].array().expect("hints");
        assert_eq!(
            hints.entry("urgency").and_then(Value::variant),
            Some(&Value::Byte(1))
        );
        assert_eq!(
            hints.entry("transient").and_then(Value::variant),
            Some(&Value::from(true))
        );
        let critical = notify(Notice::Suspending, 0).expect("a call");
        let body = critical.body().expect("its body");
        let hints = body[6].array().expect("hints");
        assert_eq!(
            hints.entry("urgency").and_then(Value::variant),
            Some(&Value::Byte(2))
        );
        assert_eq!(hints.entry("transient"), None);
        assert_eq!(hints.entry("image-path"), None);
        assert_eq!(body[7], Value::from(0_i32));
    }

    #[test]
    fn close_names_the_notification_and_an_answer_its_id() {
        let call = close(12).expect("a call");
        assert_eq!(call.body().expect("its body"), [Value::from(12_u32)]);
        let answer =
            Message::method_return(&call).and_then(|answer| answer.with_body(vec![31_u32.into()]));
        // An unsent call has no serial: the answer is made of a sent one.
        assert!(answer.is_err());
        let sent =
            Message::read(&call.encode(std::num::NonZeroU32::MIN).expect("encoded")).expect("read");
        let answer = Message::method_return(&sent)
            .and_then(|answer| answer.with_body(vec![31_u32.into()]))
            .expect("an answer");
        assert_eq!(id(&answer), Some(31));
        let empty = Message::method_return(&sent).expect("an answer");
        assert_eq!(id(&empty), None);
    }
}
