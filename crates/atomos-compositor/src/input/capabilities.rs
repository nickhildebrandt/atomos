// SPDX-License-Identifier: GPL-3.0-or-later

//! The keys an input device has, as the kernel says them: the file
//! `capabilities/key` of each device under [`DEVICES`], the device's
//! `EV_KEY` bitmap from `EVIOCGBIT`. The desktop reads them once, as it
//! compiles its keymap, to choose its compose key (decision 0222): the
//! Menu key where a keyboard has one, right Ctrl where none does
//! ([`super::layout::ComposeKey::for_keyboards`]).
//!
//! The kernel writes the bitmap as hexadecimal words of a C `long`, the
//! most significant first, each without leading zeros, separated by single
//! spaces, ending in a newline: on x86-64, word `w` counted from the end
//! holds the keys `64 w` to `64 w + 63`, the key's code its bit. A keyboard
//! is a device with every key from Escape to D -- codes 1 to 31 -- as
//! udev's `input_id` decides `ID_INPUT_KEYBOARD`; a mouse's buttons or a
//! power button are no keyboard.
//!
//! What a device says is what its driver lists, not what is printed on its
//! keys: an AT keyboard (`atkbd`) lists every key its scancode set can
//! send, Menu among them, and so do most USB keyboards, whose report
//! descriptors name the whole range of keyboard usages. A keyboard that
//! says it has no Menu key has none; one that says it has one may still
//! not, which is why the machine's own choice comes first.

use std::fs;
use std::io;
use std::path::Path;

/// Where the kernel lists the input devices.
pub const DEVICES: &str = "/sys/class/input";

/// The compose key's code, `KEY_COMPOSE`: the key the kernel names for the
/// Menu key.
pub const KEY_COMPOSE: u16 = 127;

/// The highest key code, `KEY_MAX`: the bitmap has no more bits.
const KEY_MAX: u16 = 0x2ff;

/// The bits of one word of the bitmap, a C `long` on x86-64.
const WORD_BITS: u16 = 64;

/// The most words a bitmap of [`KEY_MAX`] keys has.
const WORDS: usize = (KEY_MAX / WORD_BITS + 1) as usize;

/// The keys from Escape to D, codes 1 to 31, which every keyboard has.
const KEYBOARD: u64 = 0xffff_fffe;

/// The keys a device has.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Keys {
    /// The bitmap's words, the least significant first.
    words: Vec<u64>,
}

atomos_error::error! {
    /// Why a bitmap was not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It holds no word.
        #[error("the key bitmap is empty")]
        Empty,
        /// A word is not one to sixteen hexadecimal digits, or two words are
        /// apart by other than one space.
        #[error("word {word} of the key bitmap is not a hexadecimal number of a long")]
        Word {
            /// The word, counted from 1 at the start.
            word: usize,
        },
        /// It holds more words than the keys up to the kernel's `KEY_MAX`
        /// fill.
        #[error("the key bitmap has more than {WORDS} words")]
        TooLong,
    }
}

/// The keys the bitmap `text` names, as `capabilities/key` holds it.
///
/// # Errors
///
/// [`Error`] where it is not such a bitmap.
pub fn read(text: &str) -> Result<Keys, Error> {
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.is_empty() {
        return Err(Error::Empty);
    }
    let mut words = Vec::new();
    for (index, word) in text.split(' ').enumerate() {
        if words.len() == WORDS {
            return Err(Error::TooLong);
        }
        let valid = (1..=16).contains(&word.len())
            && word
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        let value = u64::from_str_radix(word, 16)
            .ok()
            .filter(|_| valid)
            .ok_or(Error::Word { word: index + 1 })?;
        words.push(value);
    }
    words.reverse();
    Ok(Keys { words })
}

impl Keys {
    /// Whether the device has the key `code`.
    #[must_use]
    pub fn has(&self, code: u16) -> bool {
        self.words
            .get(usize::from(code / WORD_BITS))
            .is_some_and(|word| word & (1 << (code % WORD_BITS)) != 0)
    }

    /// Whether the device is a keyboard: it has every key from Escape to
    /// D.
    #[must_use]
    pub fn is_keyboard(&self) -> bool {
        self.words
            .first()
            .is_some_and(|word| word & KEYBOARD == KEYBOARD)
    }
}

/// The keys of every input device under `devices` ([`DEVICES`]) that says
/// them; a device gone before its file was read, or that says them in no
/// form [`read`] takes, is passed over.
///
/// # Errors
///
/// When `devices` cannot be listed.
pub fn of_devices(devices: &Path) -> Result<Vec<Keys>, io::Error> {
    let mut keys = Vec::new();
    for entry in fs::read_dir(devices)? {
        let path = entry?.path().join("capabilities/key");
        if let Ok(text) = fs::read_to_string(&path)
            && let Ok(device) = read(&text)
        {
            keys.push(device);
        }
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;

    use super::{Error, KEY_COMPOSE, KEY_MAX, Keys, WORDS, of_devices, read};

    /// A USB keyboard's bitmap, as a Logitech receiver's says it: every key
    /// from Escape on, Menu among them.
    const USB_KEYBOARD: &str = "1000000000007 ff9f207ac14057ff febeffdfffefffff fffffffffffffffe\n";

    #[test]
    fn a_keyboard_s_bitmap_names_its_keys_from_the_last_word_on() {
        let keys = read(USB_KEYBOARD).expect("a bitmap");
        assert!(keys.is_keyboard());
        assert!(keys.has(1), "Escape");
        assert!(keys.has(KEY_COMPOSE), "Menu");
        assert!(!keys.has(0), "no key 0");
        assert!(keys.has(192), "the first word's lowest bit");
        assert!(!keys.has(KEY_MAX), "beyond its words");
    }

    #[test]
    fn a_power_button_or_a_mouse_is_no_keyboard() {
        let power = read("8000 10000000000000 0\n").expect("a power button");
        assert!(power.has(116), "KEY_POWER");
        assert!(!power.is_keyboard());
        let mouse = read("ffff0000 0 0 0 0\n").expect("a mouse");
        assert!(!mouse.is_keyboard());
        assert!(!read("0\n").expect("nothing").is_keyboard());
        assert!(!Keys::default().is_keyboard());
    }

    #[test]
    fn a_bitmap_not_as_the_kernel_writes_it_is_refused() {
        assert_eq!(read(""), Err(Error::Empty));
        assert_eq!(read("\n"), Err(Error::Empty));
        assert_eq!(read("0 x"), Err(Error::Word { word: 2 }));
        assert_eq!(read("0  0"), Err(Error::Word { word: 2 }));
        assert_eq!(read("+1"), Err(Error::Word { word: 1 }));
        assert_eq!(read("FF"), Err(Error::Word { word: 1 }));
        assert_eq!(read("10000000000000000"), Err(Error::Word { word: 1 }));
        let longest = ["0"; WORDS].join(" ");
        assert!(read(&longest).is_ok());
        assert_eq!(read(&format!("{longest} 0")), Err(Error::TooLong));
        assert_eq!(
            Error::Word { word: 2 }.to_string(),
            "word 2 of the key bitmap is not a hexadecimal number of a long"
        );
        assert_eq!(Error::Empty.to_string(), "the key bitmap is empty");
        assert_eq!(
            Error::TooLong.to_string(),
            "the key bitmap has more than 12 words"
        );
    }

    #[test]
    fn the_devices_keys_are_read_and_a_device_that_says_none_is_passed_over() {
        let devices = tempfile::tempdir().expect("a directory");
        let device = |name: &str, bitmap: Option<&str>| {
            let capabilities = devices.path().join(name).join("capabilities");
            fs::create_dir_all(&capabilities).expect("the device's directory");
            if let Some(bitmap) = bitmap {
                fs::write(capabilities.join("key"), bitmap).expect("its keys");
            }
        };
        device("input1", Some(USB_KEYBOARD));
        device("input2", None);
        device("input3", Some("not a bitmap\n"));
        let keys = of_devices(devices.path()).expect("the devices");
        assert_eq!(keys, [read(USB_KEYBOARD).expect("a bitmap")]);
        let gone = devices.path().join("gone");
        assert_eq!(
            of_devices(&gone).map_err(|error| error.kind()),
            Err(io::ErrorKind::NotFound)
        );
    }
}
