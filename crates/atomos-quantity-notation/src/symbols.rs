// SPDX-License-Identifier: Apache-2.0

//! The domain's messages: the patterns a figure is written in -- with a
//! unit's symbol, as a share, with the exact count of bytes after it, as a
//! count of items -- and the units' symbols, each kind's own.
//!
//! The patterns and the symbols of the decimal units, of frequency, power
//! and temperature are CLDR's (`cldr-numbers-full`'s percent format,
//! `cldr-units-full`'s short units, version 49), the binary units'
//! symbols and the counts of bytes GLib's (`glib20`, whose messages they
//! are, by identifier); a language's catalogue takes its translations from
//! them, so that French writes "Go" and German "12,5 %".

use atomos_gettext::Message;

/// The context of a unit's symbol.
const SYMBOL: &str = "unit symbol";

/// A number with its unit's symbol: "6.4 GB", with a no-break space.
pub(crate) const QUANTITY: Message = Message::in_context("quantity", "%1$s\u{a0}%2$s");

/// A share in percent: "12.5%".
pub(crate) const PERCENT: Message = Message::in_context("share", "%s%%");

/// A count of bytes, GLib's message: "1,288,490,188 bytes".
pub(crate) const BYTES: Message = Message::counted("%s byte", "%s bytes");

/// A size rounded, with its exact count of bytes after it: "1.3 GB
/// (1,288,490,188 bytes)". GLib writes the brackets around its count in
/// code; here the language places them.
pub(crate) const EXACTLY: Message = Message::in_context("exact quantity", "%1$s (%2$s)");

/// A count of items, the size of a container: "3 items".
pub(crate) const ITEMS: Message = Message::counted("%s item", "%s items");

/// The byte's symbol, the first unit of a memory and of what is stored.
const BYTE: Message = Message::in_context(SYMBOL, "B");

/// The units of memory, by powers of 1024, with IEC's symbols.
pub(crate) const MEMORY: [Message; 7] = [
    BYTE,
    Message::in_context(SYMBOL, "KiB"),
    Message::in_context(SYMBOL, "MiB"),
    Message::in_context(SYMBOL, "GiB"),
    Message::in_context(SYMBOL, "TiB"),
    Message::in_context(SYMBOL, "PiB"),
    Message::in_context(SYMBOL, "EiB"),
];

/// The units of what is stored or sent, by powers of 1000, with SI's
/// symbols.
pub(crate) const STORED: [Message; 7] = [
    BYTE,
    Message::in_context(SYMBOL, "kB"),
    Message::in_context(SYMBOL, "MB"),
    Message::in_context(SYMBOL, "GB"),
    Message::in_context(SYMBOL, "TB"),
    Message::in_context(SYMBOL, "PB"),
    Message::in_context(SYMBOL, "EB"),
];

/// The units of a rate in bits, by powers of 1000.
pub(crate) const BIT_RATE: [Message; 5] = [
    Message::in_context(SYMBOL, "bit/s"),
    Message::in_context(SYMBOL, "kbit/s"),
    Message::in_context(SYMBOL, "Mbit/s"),
    Message::in_context(SYMBOL, "Gbit/s"),
    Message::in_context(SYMBOL, "Tbit/s"),
];

/// The units of a rate in bytes, by powers of 1000.
pub(crate) const BYTE_RATE: [Message; 5] = [
    Message::in_context(SYMBOL, "B/s"),
    Message::in_context(SYMBOL, "kB/s"),
    Message::in_context(SYMBOL, "MB/s"),
    Message::in_context(SYMBOL, "GB/s"),
    Message::in_context(SYMBOL, "TB/s"),
];

/// The units of a frequency, by powers of 1000.
pub(crate) const FREQUENCY: [Message; 5] = [
    Message::in_context(SYMBOL, "Hz"),
    Message::in_context(SYMBOL, "kHz"),
    Message::in_context(SYMBOL, "MHz"),
    Message::in_context(SYMBOL, "GHz"),
    Message::in_context(SYMBOL, "THz"),
];

/// The watt.
pub(crate) const WATT: Message = Message::in_context(SYMBOL, "W");

/// The degree Celsius.
pub(crate) const CELSIUS: Message = Message::in_context(SYMBOL, "\u{b0}C");

/// The degree Fahrenheit.
pub(crate) const FAHRENHEIT: Message = Message::in_context(SYMBOL, "\u{b0}F");

/// Dots per inch, a scanner's and a printer's resolution.
pub(crate) const DOTS_PER_INCH: Message = Message::in_context(SYMBOL, "dpi");

/// The millimetre, a paper's side where the locale measures metric.
pub(crate) const MILLIMETRE: Message = Message::in_context(SYMBOL, "mm");

/// The inch, a paper's side where the locale measures as the United States.
pub(crate) const INCH: Message = Message::in_context(SYMBOL, "in");

/// A width by a height: "210 × 297".
pub(crate) const BY: Message = Message::in_context("dimensions", "%1$s \u{d7} %2$s");

/// Every message, in the order a template lists them: the patterns, then
/// the symbols, each once.
pub(crate) fn messages() -> Vec<Message> {
    let mut all = vec![QUANTITY, PERCENT, BYTES, EXACTLY, ITEMS];
    all.extend(MEMORY);
    all.extend(STORED.iter().skip(1));
    all.extend(BIT_RATE);
    all.extend(BYTE_RATE);
    all.extend(FREQUENCY);
    all.extend([
        WATT,
        CELSIUS,
        FAHRENHEIT,
        DOTS_PER_INCH,
        MILLIMETRE,
        INCH,
        BY,
    ]);
    all
}

/// The messages filled with values, whose translations keep their
/// placeholders.
pub(crate) fn filled() -> Vec<Message> {
    vec![QUANTITY, PERCENT, BYTES, EXACTLY, ITEMS, BY]
}

/// The note to translators of `message`.
pub(crate) fn note(message: &Message) -> Option<&'static str> {
    let note = match *message {
        QUANTITY => {
            "%1$s is a number, %2$s its unit's symbol, such as GB; between them a no-break space, \
             or the language's own spacing as CLDR's short unit patterns have it."
        }
        PERCENT => {
            "%s is a number; the language's percent pattern, as CLDR's percent format has it: \
             English 12.5%, German 12,5 % with a no-break space."
        }
        BYTES => "%s is a count of bytes, written with the locale's digit groups.",
        EXACTLY => {
            "%1$s is a size rounded, such as 1.3 GB; %2$s its exact count of bytes, such as \
             1,288,490,188 bytes."
        }
        ITEMS => "%s is how many items a folder or an archive's folder holds.",
        BY => "%1$s is a width, %2$s a height, both numbers: a paper's size, 210 \u{d7} 297.",
        _ if message.context == Some(SYMBOL) => {
            "A unit's symbol, as the language writes it on a product's box (CLDR's short unit)."
        }
        _ => return None,
    };
    Some(note)
}

#[cfg(test)]
mod tests {
    use atomos_gettext::Message;

    use super::{BYTE, MEMORY, STORED, filled, messages, note};

    #[test]
    fn the_byte_is_both_kinds_first_unit_and_named_once() {
        assert_eq!(MEMORY[0], BYTE);
        assert_eq!(STORED[0], BYTE);
        assert_eq!(
            messages()
                .iter()
                .filter(|message| **message == BYTE)
                .count(),
            1
        );
        assert_eq!(messages().len(), 5 + 7 + 6 + 5 + 5 + 5 + 7);
    }

    #[test]
    fn every_filled_message_is_a_message_and_noted() {
        for message in filled() {
            assert!(messages().contains(&message), "{message:?}");
            assert!(note(&message).is_some(), "{message:?}");
        }
        assert_eq!(note(&Message::in_context("elsewhere", "B")), None);
    }
}
