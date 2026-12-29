// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/util.cpp`; ported to Rust, the words untranslated.
//!
//! A process's priority as a person reads it: its nice value in upstream's
//! five words (`src/util.cpp`, `get_nice_level`), which the Priority column
//! and a process's properties show.

use atomos_gettext::Message;

/// A nice value below -7.
pub(crate) const VERY_HIGH: Message = Message::new("Very High");
/// From -7 to -3.
pub(crate) const HIGH: Message = Message::new("High");
/// From -2 to 2.
pub(crate) const NORMAL: Message = Message::new("Normal");
/// From 3 to 6.
pub(crate) const LOW: Message = Message::new("Low");
/// From 7 on.
pub(crate) const VERY_LOW: Message = Message::new("Very Low");

/// The word of the nice value `nice`.
#[must_use]
pub const fn level(nice: i32) -> Message {
    match nice {
        ..-7 => VERY_HIGH,
        -7..-2 => HIGH,
        -2..3 => NORMAL,
        3..7 => LOW,
        _ => VERY_LOW,
    }
}

/// Every message of this module.
pub(crate) fn messages() -> Vec<Message> {
    vec![VERY_HIGH, HIGH, NORMAL, LOW, VERY_LOW]
}

#[cfg(test)]
mod tests {
    use super::{HIGH, LOW, NORMAL, VERY_HIGH, VERY_LOW, level, messages};

    #[test]
    fn each_nice_value_has_upstream_s_word() {
        for (nice, word) in [
            (-20, VERY_HIGH),
            (-8, VERY_HIGH),
            (-7, HIGH),
            (-3, HIGH),
            (-2, NORMAL),
            (0, NORMAL),
            (2, NORMAL),
            (3, LOW),
            (6, LOW),
            (7, VERY_LOW),
            (19, VERY_LOW),
        ] {
            assert_eq!(level(nice), word, "{nice}");
        }
        assert_eq!(messages().len(), 5);
    }
}
