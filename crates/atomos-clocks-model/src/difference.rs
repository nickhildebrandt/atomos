// SPDX-License-Identifier: GPL-3.0-or-later

//! How far a place's clock is from the local one, the sentence of
//! `get_time_difference_message` of `src/utils.vala:54-83`: "Current
//! timezone" at the local offset, else the difference as a span in words by
//! the desktop's one writer of spans (`atomos_time_notation::duration`,
//! roadmap M22.352), in hours however far -- "4 h 45 min ahead", "1 h
//! behind", "26 h behind".
//!
//! Upstream wrote the difference as a count of hours, whole as `%.0f`, a
//! half as `%.1f` and anything else as `%.2f` -- "5.75 hours ahead" for
//! Kathmandu's offset; here the hours and minutes are said as every span of
//! the desktop says them.

use std::time::Duration;

use atomos_gettext::Translation;
use atomos_time_notation::duration::offset;

use crate::text::{AHEAD, BEHIND, CURRENT_TIMEZONE, Text};

/// The difference between the local clock and a place's, in seconds: the
/// local offset minus the place's, so that a positive difference is a place
/// behind; its span's words said by `translation`.
#[must_use]
pub fn time_difference(seconds: i64, translation: &dyn Translation) -> Text {
    if seconds == 0 {
        return Text::of(CURRENT_TIMEZONE);
    }
    let message = if seconds > 0 { BEHIND } else { AHEAD };
    let written = offset(Duration::from_secs(seconds.unsigned_abs()), translation);
    Text::with(message, vec![Text::Literal(written)])
}

#[cfg(test)]
mod tests {
    use atomos_gettext::English;

    use super::time_difference;

    #[test]
    fn the_local_offset_is_the_current_timezone() {
        assert_eq!(time_difference(0, &English).to_string(), "Current timezone");
    }

    #[test]
    fn a_place_behind_and_ahead_is_said_as_a_span() {
        let said = |seconds| time_difference(seconds, &English).to_string();
        assert_eq!(said(3600), "1\u{a0}h behind");
        assert_eq!(said(-7200), "2\u{a0}h ahead");
        assert_eq!(said(-1800), "30\u{a0}min ahead");
        assert_eq!(said(-20_700), "5\u{a0}h 45\u{a0}min ahead", "Kathmandu");
        assert_eq!(
            said(45_900),
            "12\u{a0}h 45\u{a0}min behind",
            "the Chatham Islands"
        );
    }
}
