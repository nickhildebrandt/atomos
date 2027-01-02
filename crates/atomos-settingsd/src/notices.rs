// SPDX-License-Identifier: GPL-3.0-or-later

//! The settings daemon's notifications (decision 0215), as the
//! freedesktop Desktop Notifications Specification 1.3 asks them of the
//! session's server (`org.freedesktop.Notifications`, rulebook R21.2), by
//! the one description's typed call
//! (`atomos_notifications_interface::freedesktop::Notify`): GNOME's words,
//! icons, urgencies and timeouts, ported from gnome-settings-daemon's power
//! plugin (`engine_charge_low`, `engine_charge_critical`,
//! `engine_charge_action`, `show_sleep_warning`, `create_notification`).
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

use atomos_notifications_interface::freedesktop::{Hints, Notify, Urgency};
use atomos_quantity_notation::{Notation, Share};

use crate::state::Notice;

/// The name the notifications are shown under (GNOME's `_("Power")`).
pub const APPLICATION: &str = "Power";

/// How long a low battery's notification shows, in milliseconds
/// (`GSD_POWER_MANAGER_NOTIFY_TIMEOUT_LONG`).
pub const SHOWN_LONG: i32 = 30_000;

/// The category of every notice: a device's (the specification's
/// `device`).
pub const CATEGORY: &str = "device";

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

/// The server's `Notify` of `notice`, in place of the notification
/// `replaces` (nought for none): its words, its icon as the notification's
/// and as its image, critical urgency where it is critical -- which shows
/// through Do Not Disturb -- and normal, transient, where it is not.
#[must_use]
pub fn notification(notice: Notice, replaces: u32) -> Notify {
    let text = text(notice);
    Notify {
        app_name: APPLICATION.to_owned(),
        replaces_id: replaces,
        app_icon: text.icon.unwrap_or_default().to_owned(),
        summary: text.summary.to_owned(),
        body: text.body,
        actions: Vec::new(),
        hints: Hints {
            urgency: Some(if text.critical {
                Urgency::Critical
            } else {
                Urgency::Normal
            }),
            category: Some(CATEGORY.to_owned()),
            image_path: text.icon.map(str::to_owned),
            transient: !text.critical,
            ..Hints::default()
        },
        expire_timeout: text.timeout,
    }
}

#[cfg(test)]
mod tests {
    //! Each notice's words and hints, as GNOME's, and the calls made of
    //! them.

    use atomos_dbus::message::Message;
    use atomos_dbus::value::Value;
    use atomos_notifications_interface::freedesktop::{self, Hints, Notify, Urgency};

    use super::{SHOWN_LONG, Text, notification, text};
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
    fn each_notice_is_notified_with_its_urgency_icon_category_and_timeout() {
        let low = notification(
            Notice::Low {
                percent: 9,
                saver: false,
            },
            4,
        );
        assert_eq!(
            low,
            Notify {
                app_name: "Power".to_owned(),
                replaces_id: 4,
                app_icon: "battery-low-symbolic".to_owned(),
                summary: "Low Battery".to_owned(),
                body: "9% battery remaining".to_owned(),
                actions: Vec::new(),
                hints: Hints {
                    urgency: Some(Urgency::Normal),
                    category: Some("device".to_owned()),
                    image_path: Some("battery-low-symbolic".to_owned()),
                    transient: true,
                    ..Hints::default()
                },
                expire_timeout: SHOWN_LONG,
            }
        );
        let critical = notification(Notice::Suspending, 0);
        assert_eq!(
            critical.hints,
            Hints {
                urgency: Some(Urgency::Critical),
                category: Some("device".to_owned()),
                ..Hints::default()
            }
        );
        assert_eq!(
            (
                critical.app_icon.as_str(),
                critical.replaces_id,
                critical.expire_timeout
            ),
            ("", 0, 0)
        );
        for notice in [Notice::Critical, Notice::Empty] {
            let notified = notification(notice, 7);
            assert_eq!(notified.hints.urgency, Some(Urgency::Critical));
            assert!(!notified.hints.transient);
            assert_eq!(notified.expire_timeout, 0);
            assert_eq!(notified.hints.image_path.as_deref(), text(notice).icon);
        }
    }

    #[test]
    fn the_call_is_the_specification_s_and_its_answer_names_the_id() {
        let call = notification(Notice::Critical, 3)
            .call()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(call.signature().to_string(), "susssasa{sv}i");
        assert_eq!(
            Notify::read(call.body().unwrap_or_default()),
            Ok(notification(Notice::Critical, 3))
        );
        let sent = Message::read(
            &call
                .encode(std::num::NonZeroU32::MIN)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let answer = Message::method_return(&sent)
            .and_then(|answer| answer.with_body(vec![31_u32.into()]))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(freedesktop::notified(&answer).ok(), Some(31));
        let empty = Message::method_return(&sent)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(freedesktop::notified(&empty).ok(), None);
        let close =
            freedesktop::close(12).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(close.body().ok(), Some(&[Value::from(12_u32)][..]));
    }
}
