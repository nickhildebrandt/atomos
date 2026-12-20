// SPDX-License-Identifier: GPL-3.0-or-later

//! The messages the alarm service shows in its notifications, as GNOME
//! Clocks 51.0 wrote them, and the domain they are translated in: the
//! Clocks' own, whose catalogue both programs share (decision 0138). The
//! service looks them up; Clocks lists them in its translation template
//! with its own, so that a translation of Clocks translates the service
//! too.

use atomos_gettext::Message;

/// The Clocks' translation domain, the service's messages' as well.
pub const DOMAIN: &str = "atomos-clocks";

/// The title of an alarm's notification.
pub const ALARM: Message = Message::new("Alarm");
/// The button of an alarm's notification that stops it.
pub const STOP: Message = Message::new("Stop");
/// The button of an alarm's notification that snoozes it.
pub const SNOOZE: Message = Message::new("Snooze");
/// The title of the notification of a timer that ended.
pub const TIME_IS_UP: Message = Message::new("Time is up!");
/// The body of the notification of a timer that ended.
pub const TIMER_FINISHED: Message = Message::new("Timer countdown finished");

/// Every message of the service, in the order a template lists them.
pub const ALL: [Message; 5] = [ALARM, STOP, SNOOZE, TIME_IS_UP, TIMER_FINISHED];

#[cfg(test)]
mod tests {
    use super::ALL;

    #[test]
    fn each_message_is_plain_without_a_context_or_a_plural() {
        for message in ALL {
            assert_eq!(message.context, None);
            assert_eq!(message.plural, None);
            assert_ne!(message.identifier, "");
        }
    }
}
