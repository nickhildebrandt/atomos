// SPDX-License-Identifier: GPL-3.0-or-later

//! The names of the files a capture writes (GNOME Camera's
//! `picture_file_name` and `video_file_name`, `src/utils.rs:14-48`).
//!
//! Upstream names a picture "Photo from 2023-05-21 11-05-59.123456.jpeg"
//! and a video "Recording from ... .webm": the translated message, its
//! `{date}` the local time to the microsecond. The port keeps both, and
//! the format of the time.
//!
//! Where the port departs from upstream (**F**):
//!
//! - a translation is a file's name here, so it is used only where it can
//!   be one and keeps the time: where it holds `{date}` exactly once, no
//!   other brace, no `/` and no NUL. Upstream's `formatx!` panics on a
//!   translation it cannot fill (`.expect("Wrong format in translatable
//!   string")`) and writes a `/` in one into the path; here such a
//!   translation gives way to the English message;
//! - upstream writes over a file of the same name; the program creates a
//!   file only where none is, and asks for the name of a further
//!   `attempt`, " (2)" and on, where one is;
//! - upstream names a capture "Photo 123456" by a random number where the
//!   local time cannot be read (`src/utils.rs:28-33`); GLib reads it on
//!   every system the port runs on, and the fallback and its two messages
//!   are not ported.

use crate::text::{PHOTO_FROM, RECORDING_FROM};

/// What a capture is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A picture.
    Picture,
    /// A video.
    Video,
}

impl Kind {
    /// Both kinds.
    pub const ALL: [Self; 2] = [Self::Picture, Self::Video];

    /// Its file's extension: upstream's `jpeg` for a picture
    /// (`PictureFormat::Jpeg`) and `webm` for a video.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Picture => "jpeg",
            Self::Video => "webm",
        }
    }

    /// The message its file is named by, untranslated.
    #[must_use]
    pub const fn message(self) -> atomos_gettext::Message {
        match self {
            Self::Picture => PHOTO_FROM,
            Self::Video => RECORDING_FROM,
        }
    }
}

/// A moment of the local time, as GLib's `DateTime` gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Moment {
    /// The year.
    pub year: i32,
    /// The month, 1 to 12.
    pub month: u8,
    /// The day of the month, 1 to 31.
    pub day: u8,
    /// The hour, 0 to 23.
    pub hour: u8,
    /// The minute, 0 to 59.
    pub minute: u8,
    /// The second, 0 to 60.
    pub second: u8,
    /// The microsecond, 0 to 999,999.
    pub microsecond: u32,
}

/// `moment` as upstream's `DATE_FORMAT` writes it, `%Y-%m-%d
/// %H-%M-%S.%f`: "2023-05-21 11-05-59.012345", every field zero-padded
/// and the microseconds six digits (`src/utils.rs:12`).
#[must_use]
pub fn stamp(moment: &Moment) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}-{:02}-{:02}.{:06}",
        moment.year,
        moment.month,
        moment.day,
        moment.hour,
        moment.minute,
        moment.second,
        moment.microsecond
    )
}

/// The placeholder of the time in a name's message.
const DATE: &str = "{date}";

/// Whether a translated message can name a file: `{date}` once, no other
/// brace, no `/` and no NUL.
fn names_a_file(template: &str) -> bool {
    template.matches(DATE).count() == 1
        && !template.replace(DATE, "").contains(['{', '}', '/', '\0'])
}

/// The name of the `attempt`th file of a capture of `kind` at `stamp`,
/// named by `template`, its message translated: `{date}` filled with the
/// stamp, " (`attempt`)" from the second attempt on, and the kind's
/// extension. A template that cannot name a file gives way to the English
/// message.
#[must_use]
pub fn file_name(kind: Kind, template: &str, stamp: &str, attempt: u32) -> String {
    let template = if names_a_file(template) {
        template
    } else {
        kind.message().identifier
    };
    let named = template.replace(DATE, stamp);
    if attempt <= 1 {
        format!("{named}.{}", kind.extension())
    } else {
        format!("{named} ({attempt}).{}", kind.extension())
    }
}
