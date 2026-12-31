// SPDX-License-Identifier: Apache-2.0

//! How atomos writes a quantity for a person to read: one writer of each
//! kind, toolkit-free, which the desktop's apps, its shell and its settings
//! call as the command line does (CONTRIBUTING §5d, "A quantity for a
//! person"; roadmap M22.628).
//!
//! **The base is the one the thing is sold and specified in**, so that the
//! number on the screen is the number on the box, and the kind decides it,
//! by construction:
//!
//! - [`Memory`] -- main memory, swap, video memory, a process's or a
//!   unit's memory, the ZFS ARC -- in binary units with IEC symbols:
//!   `KiB`, `MiB`, `GiB`, `TiB` ("32 GiB" for a 32 GiB module).
//! - [`Stored`] -- drives, pools, partitions, file systems, files,
//!   archives, downloads, images, and every amount transferred -- in
//!   decimal units: `kB`, `MB`, `GB`, `TB` ("512 GB" for a 512 GB drive).
//! - [`BitRate`] -- a network's rate -- in bits, decimal: `kbit/s`,
//!   `Mbit/s`, `Gbit/s`, as a line is sold and the configuration writes it.
//! - [`ByteRate`] -- a disk's throughput -- in bytes, decimal: `MB/s`.
//! - [`Share`], [`Temperature`] (in the locale's measurement system,
//!   [`Measurement`]), [`Frequency`] (`3.2 GHz`), [`Power`] (`W`),
//!   [`Resolution`] (`dpi`), and a [`Count`] or a count of [`Items`];
//!   and the one catalogue of paper sizes ([`paper`]), keyed by PWG
//!   5101.1's names, each with its name and its dimensions in the locale's
//!   measurement system.
//!
//! No kind writes a decimal symbol for a binary value or the reverse: the
//! symbols are the kind's own and nothing else can name one. A size a
//! person writes is read by the one reader beside the writers, [`size`]:
//! a whole number and a unit's symbol written out, `4GiB` or `4GB`, never a
//! bare `4G`, which could be either.
//!
//! **Precision** ([`Figure`]): in its unit, a value below 100 is written
//! with one decimal and from 100 on with none ("6.4 GB", "31.0 GiB",
//! "476 GB"); a count of bytes below the first unit as whole bytes ("512
//! B"); a value that is a whole number of its unit exactly as a whole
//! number ("32 GiB"). A value is rounded to the nearest by default, and up
//! or down where it is set against a limit ([`Rounding`]): what is needed
//! is rounded up and what is free down, so that the comparison holds on
//! the screen. Where the exact figure is compared, [`Stored::exactly`]
//! writes it after the rounded one, in bytes. A whole and its parts are
//! written together by [`Parts`], so that the parts on the screen add up
//! to the whole on the screen.
//!
//! **The person's locale writes the number** ([`Numbers`]): the radix and
//! the digit group separator, which a program reads of the C library
//! (`atomos_textdomain::Conventions`, decision 0331) and hands in. The
//! percent pattern, the pattern of a number with its unit and the units'
//! symbols are messages of this crate's own domain, [`DOMAIN`], whose
//! catalogues sit in its `po/` and are laid into every image with a
//! desktop beside the apps', their translations taken from CLDR 49 and
//! GLib's catalogue, so that each language places its own space: English
//! "12.5%", German "12,5 %". Between a number and a unit's symbol stands a
//! no-break space (U+00A0). A program looks a message up through
//! `atomos_gettext::Translation`: the desktop's kit in this domain, the
//! command line in English (`atomos_gettext::English`, with
//! [`Numbers::C`]: [`Notation::ENGLISH`]).
//!
//! **Nought and not known are different signs**: a measured nought is
//! written as nought ("0 B/s"), and a value not known or not readable is
//! [`NOT_KNOWN`], one sign every program uses.
//!
//! ```
//! use atomos_quantity_notation::{Memory, Notation, Share, Stored};
//!
//! let english = Notation::ENGLISH;
//! assert_eq!(Memory(32 << 30).written(&english), "32\u{a0}GiB");
//! assert_eq!(Stored(6_400_000_000).written(&english), "6.4\u{a0}GB");
//! assert_eq!(Share::tenths(12.5).written(&english), "12.5%");
//! ```

#![forbid(unsafe_code)]

mod count;
mod figure;
mod measure;
pub mod paper;
mod parts;
mod share;
pub mod size;
mod symbols;
mod temperature;

use atomos_gettext::{English, Message, Translation};

pub use count::{Count, Items};
pub use figure::{Figure, Numbers, Rounding};
pub use measure::{BitRate, ByteRate, Frequency, Memory, Power, Resolution, Stored};
pub use parts::{Parts, Written};
pub use share::{Precision, Share};
pub use temperature::{Measurement, Temperature};

/// The crate's message domain: its catalogues' name, under
/// `/usr/share/locale/<language>/LC_MESSAGES/`.
pub const DOMAIN: &str = "atomos-quantity-notation";

/// The one sign of a value that is not known or could not be read: an em
/// dash (U+2014). A measured nought is written as nought, never as this.
pub const NOT_KNOWN: &str = "\u{2014}";

/// How quantities are written for one reader: the translation of this
/// crate's messages and the locale's numbers.
#[derive(Clone, Copy)]
pub struct Notation<'a> {
    /// The translation of the domain's messages.
    pub translation: &'a dyn Translation,
    /// The locale's radix and digit group separator.
    pub numbers: Numbers,
}

impl std::fmt::Debug for Notation<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Notation")
            .field("numbers", &self.numbers)
            .finish_non_exhaustive()
    }
}

impl Notation<'_> {
    /// The command line's: English, in the C locale's numbers -- a full
    /// stop and no digit groups -- as every tool of atomos writes.
    pub const ENGLISH: Notation<'static> = Notation {
        translation: &English,
        numbers: Numbers::C,
    };

    /// `figure` with the unit `symbol` after it, by the language's pattern
    /// of a number and a unit.
    pub(crate) fn with_unit(&self, figure: &figure::Figure, symbol: &Message) -> String {
        atomos_gettext::filled(
            &self.translation.text(&symbols::QUANTITY),
            &[figure.written(self.numbers), self.translation.text(symbol)],
        )
    }
}

/// Every message of the domain, in the order of the modules that say
/// them: the template of its catalogues.
#[must_use]
pub fn messages() -> Vec<Message> {
    let mut all = symbols::messages();
    all.extend(paper::messages());
    all
}

/// The messages a writer fills with `atomos_gettext::filled`, whose
/// translations must keep their `printf` placeholders.
#[must_use]
pub fn filled_messages() -> Vec<Message> {
    symbols::filled()
}

/// The note to translators of `message`, where it has one.
#[must_use]
pub fn note(message: &Message) -> Option<&'static str> {
    symbols::note(message).or_else(|| paper::note(message))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_gettext::Message;

    use super::{Notation, Numbers, messages, note};

    #[test]
    fn every_message_is_named_once_and_noted() {
        let all = messages();
        let distinct: BTreeSet<_> = all.iter().collect();
        assert_eq!(distinct.len(), all.len());
        let unnoted: Vec<_> = all
            .iter()
            .filter(|message| note(message).is_none())
            .collect();
        assert_eq!(unnoted, Vec::<&Message>::new());
        assert_eq!(note(&Message::new("elsewhere")), None);
    }

    #[test]
    fn the_command_line_s_notation_is_english_in_the_c_locale_s_numbers() {
        let english = Notation::ENGLISH;
        assert_eq!(english.numbers, Numbers::C);
        assert_eq!(english.translation.text(&Message::new("GB")), "GB");
        assert_eq!(
            format!("{english:?}"),
            "Notation { numbers: Numbers { radix: '.', group_separator: None }, .. }"
        );
    }
}
