// SPDX-License-Identifier: MIT OR Apache-2.0

//! A network interface's name, read once ([`InterfaceName::read`]).
//!
//! The kernel holds an interface's name in a field of `IFNAMSIZ` bytes,
//! 16, its terminating NUL among them, and refuses a name it cannot use as
//! a directory or a word of its own (netdevice(7); `dev_valid_name` in
//! `net/core/dev.c`, measured in `tests/kernel.rs`). systemd.link(5)
//! documents the narrower rule a name is portable under, by which udev and
//! every tool that takes "a name or an index" read one. A name read here
//! meets both:
//!
//! - one to [`InterfaceName::LONGEST`] bytes, 15;
//! - every byte printable ASCII (`!` to `~`), but for `/`, `:` and `%`;
//! - not `.` or `..`, nor `all` or `default`;
//! - not a number, in any notation an index is written in: digits with
//!   or without a sign, or a hexadecimal, octal or binary number behind
//!   its prefix (`0x1f`, `0o7`, `0b1`).
//!
//! A refusal ([`Error`]) names what refused it -- the byte and its offset,
//! the length, the word or the number -- and why the kernel or a tool
//! would misread it.
//!
//! The rule is written from the kernel's interface, systemd's published
//! manual pages and what its two oracles answered, measured; no other
//! implementation's source was read. The manual page says no more of a
//! number than "fully numeric"; which notations udev reads as one -- a
//! sign, `0x`, `0o`, `0b` -- was asked of udev (2026-12-31), and the rule
//! refuses every number in them, a little more than udev does. The
//! oracles are the kernel itself, a card renamed to each name in a network
//! of the test's own (`tests/kernel.rs`), and udev as Debian ships it,
//! asked of a `.link` file that names the card (`tests/oracle.rs`).
//!
//! A name read once is the one a card is named by in every call that names
//! it: `atomos-syscall-process`'s `netdevice` and `atomos-syscall`'s
//! socket options and PPPoE address take an [`InterfaceName`], and lay it
//! into the kernel's field as [`InterfaceName::field`] gives it. A card
//! another program named outside the rule -- `1234`, which the kernel
//! takes -- is listed by `atomos-syscall`'s `interfaces` as the kernel's
//! bytes, and is no name atomos asks by.
//!
//! ```
//! use atomos_interface_name::{Error, InterfaceName};
//!
//! let name = InterfaceName::read(b"lan0")?;
//! assert_eq!(name.as_str(), "lan0");
//! assert_eq!(&name.field()[..5], b"lan0\0");
//!
//! assert_eq!(
//!     InterfaceName::read(b"lan/0"),
//!     Err(Error::Byte { byte: b'/', offset: 3 })
//! );
//! assert_eq!(InterfaceName::read(b"0x1f"), Err(Error::Number));
//! # Ok::<(), Error>(())
//! ```

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

/// The bytes of the kernel's field for an interface's name, its NUL
/// among them: `IFNAMSIZ`.
pub const FIELD: usize = 16;

/// The words the kernel gives a meaning of its own where an interface's
/// name stands: `.` and `..`, the directory of each interface's own and
/// its parent, and `all` and `default`, the settings of every interface
/// and of each interface made after (`/proc/sys/net/ipv4/conf/all`).
const RESERVED: [&str; 4] = [".", "..", "all", "default"];

/// A network interface's name, as [`InterfaceName::read`] took it, or a
/// constant of the program's own [`InterfaceName::new`] judged alike: one
/// to fifteen bytes of printable ASCII but `/`, `:` and `%`, neither a
/// word the kernel reserves nor a number.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterfaceName(Cow<'static, str>);

impl InterfaceName {
    /// The most bytes a name has: [`FIELD`] less its NUL.
    pub const LONGEST: usize = FIELD - 1;

    /// `lo`, the loopback's name in every network namespace.
    pub const LOOPBACK: Self = Self::new("lo");

    /// The name `bytes` say.
    ///
    /// # Errors
    ///
    /// [`Error`]: where `bytes` are none or more than [`Self::LONGEST`],
    /// at the first byte no name has, and for a word the kernel reserves
    /// or a number.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        judged(bytes)?;
        Ok(Self(Cow::Owned(
            bytes.iter().copied().map(char::from).collect(),
        )))
    }

    /// `name`, a name the program itself is written with, as a constant
    /// holds it: `const WIRE: InterfaceName = InterfaceName::new("wire");`
    /// is judged as [`Self::read`] judges, as the program is compiled.
    ///
    /// # Panics
    ///
    /// Where `name` is no interface's name, which is the program's mistake,
    /// not its input's -- and in a constant, an error of the compiler's.
    #[must_use]
    pub const fn new(name: &'static str) -> Self {
        assert!(
            judged(name.as_bytes()).is_ok(),
            "an interface's name is one to fifteen bytes of printable ASCII but `/`, `:` and \
             `%`, neither `.`, `..`, `all` nor `default`, and no number"
        );
        Self(Cow::Borrowed(name))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name's bytes, without a NUL.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// The name as the kernel's field holds it (`ifr_name`, a PPPoE
    /// address's `dev`): its bytes, then NULs to [`FIELD`] -- at least
    /// one, which ends it.
    #[must_use]
    pub fn field(&self) -> [u8; FIELD] {
        let mut field = [0; FIELD];
        for (to, &from) in field.iter_mut().zip(self.as_bytes()) {
            *to = from;
        }
        field
    }
}

impl FromStr for InterfaceName {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        Self::read(text.as_bytes())
    }
}

impl fmt::Display for InterfaceName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

atomos_error::error! {
    /// Why bytes are no interface's name.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// No byte at all.
        #[error("an interface's name has one byte at least, and this has none")]
        Empty,
        /// More bytes than [`InterfaceName::LONGEST`], which the kernel's field
        /// would cut short to another name.
        #[error(
            "an interface's name has 15 bytes at most -- the kernel's field holds 16 with the NUL \
         that ends it -- and this has {length}"
        )]
        Long {
            /// The bytes given.
            length: usize,
        },
        /// A byte no name has, and its offset in the bytes given, counted from
        /// nought: the first such byte.
        #[error("{} at offset {offset} is in no interface's name: {}", Shown(*byte), why(*byte))]
        Byte {
            /// The byte.
            byte: u8,
            /// Where it stands.
            offset: usize,
        },
        /// A word the kernel gives a meaning of its own.
        #[error(
            "`{word}` is no interface's name: the kernel reserves it, as {}",
            reserved_for(word)
        )]
        Reserved {
            /// The word.
            word: &'static str,
        },
        /// A number, which a tool that takes an interface by its name or its
        /// index reads as the index.
        #[error(
            "a number is no interface's name: a tool that takes an interface by its name or its \
         index would read it as an index"
        )]
        Number,
    }
}

/// What `bytes` are as a name: nothing to refuse, or the first refusal,
/// in the order [`Error`]'s variants stand. A constant's function, so that
/// [`InterfaceName::new`] judges as the program is compiled.
const fn judged(bytes: &[u8]) -> Result<(), Error> {
    if bytes.is_empty() {
        return Err(Error::Empty);
    }
    if bytes.len() > InterfaceName::LONGEST {
        return Err(Error::Long {
            length: bytes.len(),
        });
    }
    let (mut rest, mut offset) = (bytes, 0);
    while let [byte, after @ ..] = rest {
        if !admitted(*byte) {
            return Err(Error::Byte {
                byte: *byte,
                offset,
            });
        }
        (rest, offset) = (after, offset + 1);
    }
    let mut words: &[&'static str] = &RESERVED;
    while let &[word, ref others @ ..] = words {
        if same(bytes, word.as_bytes()) {
            return Err(Error::Reserved { word });
        }
        words = others;
    }
    if number(bytes) {
        return Err(Error::Number);
    }
    Ok(())
}

/// Whether a name has `byte`: printable ASCII but `/`, `:` and `%`.
const fn admitted(byte: u8) -> bool {
    byte.is_ascii_graphic() && !matches!(byte, b'/' | b':' | b'%')
}

/// Whether `one` and `other` are the same bytes.
const fn same(one: &[u8], other: &[u8]) -> bool {
    let (mut one, mut other) = (one, other);
    loop {
        match (one, other) {
            ([], []) => return true,
            ([first, one_rest @ ..], [second, other_rest @ ..]) if *first == *second => {
                (one, other) = (one_rest, other_rest);
            }
            _ => return false,
        }
    }
}

/// Why a name has no `byte`, said for a person.
fn why(byte: u8) -> &'static str {
    match byte {
        b'/' => {
            "the kernel names a directory of each interface after it, and a slash divides a \
             path"
        }
        b':' => "a colon divides an interface's name from an IPv4 address's label (`lan0:1`)",
        b'%' => {
            "a percent sign divides an IPv6 address from its interface (`fe80::1%lan0`), and the \
             kernel reads `%d` in a name as a number for it to choose"
        }
        b' ' => "a name is one word, and white space ends it",
        _ if byte.is_ascii_control() => "a name is printable, and a control character is not",
        _ => "a name is ASCII, the one script every tool reads the same",
    }
}

/// What the kernel reserves `word` for, said for a person.
fn reserved_for(word: &str) -> &'static str {
    match word {
        "." => "the directory of an interface's own",
        ".." => "the directory above an interface's own",
        "all" => "the settings of every interface (`/proc/sys/net/ipv4/conf/all`)",
        _ => "the settings of each interface made after (`/proc/sys/net/ipv4/conf/default`)",
    }
}

/// A byte as a refusal shows it: printable ASCII quoted, any other in
/// hexadecimal.
struct Shown(u8);

impl fmt::Display for Shown {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_ascii_graphic() || self.0 == b' ' {
            write!(formatter, "`{}`", char::from(self.0))
        } else {
            write!(formatter, "the byte 0x{:02x}", self.0)
        }
    }
}

/// Whether `bytes` are a number in a notation an index is written in: an
/// optional sign, then decimal digits, or `0x`, `0o` or `0b` (in either
/// case) and the digits of that base.
const fn number(bytes: &[u8]) -> bool {
    let unsigned = match bytes {
        [b'+' | b'-', rest @ ..] => rest,
        _ => bytes,
    };
    match unsigned {
        [b'0', b'x' | b'X', digits @ ..] => digits_of(digits, 16),
        [b'0', b'o' | b'O', digits @ ..] => digits_of(digits, 8),
        [b'0', b'b' | b'B', digits @ ..] => digits_of(digits, 2),
        _ => digits_of(unsigned, 10),
    }
}

/// Whether `bytes` are one digit of `radix` or more, and nothing else.
const fn digits_of(bytes: &[u8], radix: u32) -> bool {
    let mut rest = bytes;
    while let [byte, after @ ..] = rest {
        if (*byte as char).to_digit(radix).is_none() {
            return false;
        }
        rest = after;
    }
    !bytes.is_empty()
}

#[cfg(test)]
mod tests;
