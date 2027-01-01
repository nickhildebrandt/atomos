// SPDX-License-Identifier: Apache-2.0

//! What an entry names by number: a space, a node, a device, a person's
//! account, a node's version, a space key's generation, and the head of a
//! log its author saw.
//!
//! A space, a node and a device are named by 128 random bits, drawn once
//! where each is made and never changed (a node keeps its number through
//! every move and rename, so that a move is never a delete and an add,
//! drivestudy-report.md §2 point 3), written as 32 lower-case hexadecimal
//! digits. A person is named by her account's number in Identity, in
//! decimal, never by a name the model holds (D-20261229-2343-5: the number
//! stays, with a pseudonym, after her name is erased). Every value is
//! written in one way, and read back only as written.

use std::fmt;
use std::str::FromStr;

use atomos_ledger::hash::{self, Hash};

atomos_error::error! {
    /// Why a text is none of this module's values.
    #[error("the text is no {holds} as an entry writes one")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unread {
        /// What it should have been.
        pub holds: &'static str,
    }
}

/// `text` read as 32 lower-case hexadecimal digits, the one way a number
/// of 128 bits is written, by the one reader of hexadecimal (decision
/// 0053): a digit in upper case, a sign, or a length other than 32 is
/// refused.
fn bits(text: &str, holds: &'static str) -> Result<u128, Unread> {
    atomos_hexadecimal::decode::<[u8; 16]>(text)
        .map(u128::from_be_bytes)
        .map_err(|_| Unread { holds })
}

/// `number` as 32 lower-case hexadecimal digits, by the one writer of
/// hexadecimal (decision 0053).
fn write_bits(formatter: &mut fmt::Formatter<'_>, number: u128) -> Result<(), fmt::Error> {
    formatter.write_str(&atomos_hexadecimal::encode(number.to_be_bytes()))
}

/// `text` read as a decimal number without a sign or a leading zero, the
/// one way a count is written.
pub(crate) fn decimal(text: &str, holds: &'static str) -> Result<u64, Unread> {
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let leading_zero = text.len() > 1 && text.starts_with('0');
    match text.parse() {
        Ok(number) if digits && !leading_zero => Ok(number),
        _ => Err(Unread { holds }),
    }
}

/// A space: a person's own drive, a folder a person shares, or a project
/// folder, each with a log of its own (drivestudy-report.md §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Space(pub u128);

impl fmt::Display for Space {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_bits(formatter, self.0)
    }
}

impl FromStr for Space {
    type Err = Unread;

    fn from_str(text: &str) -> Result<Self, Unread> {
        bits(text, "space").map(Self)
    }
}

/// A node of a space's tree: a file, a folder or a space mounted there.
/// [`Node::ROOT`] is every space's root folder, there before its first
/// entry; every other node is made by an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Node(pub u128);

impl Node {
    /// Every space's root folder: no entry makes it, and it has no parent
    /// and no name.
    pub const ROOT: Node = Node(0);
}

impl fmt::Display for Node {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_bits(formatter, self.0)
    }
}

impl FromStr for Node {
    type Err = Unread;

    fn from_str(text: &str) -> Result<Self, Unread> {
        bits(text, "node").map(Self)
    }
}

/// A device a person enrolled, which signs the entries it makes with its
/// drive key (40-drivecrypt); the roster says whose it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Device(pub u128);

impl fmt::Display for Device {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_bits(formatter, self.0)
    }
}

impl FromStr for Device {
    type Err = Unread;

    fn from_str(text: &str) -> Result<Self, Unread> {
        bits(text, "device").map(Self)
    }
}

/// A person, by her account's number in Identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Account(pub u64);

impl fmt::Display for Account {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl FromStr for Account {
    type Err = Unread;

    fn from_str(text: &str) -> Result<Self, Unread> {
        decimal(text, "account").map(Self)
    }
}

/// A node's version on the server: the position in its space's log, from
/// one, of the last entry that changed the node itself -- its content, its
/// name, its place or whether it is deleted -- and nought for the root
/// before any entry changed it. An entry names the version of each node it
/// touches as its author last saw it, its base; a child's change is no
/// change of its folder, so that different files in one folder never
/// refuse each other (drivestudy-report.md §4.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(pub u64);

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl FromStr for Version {
    type Err = Unread;

    fn from_str(text: &str) -> Result<Self, Unread> {
        decimal(text, "version").map(Self)
    }
}

/// A generation of a space's key: nought at its making, one more with
/// every rotation (drivestudy-report.md §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(pub u32);

impl Generation {
    /// The generation after it, where there is one.
    #[must_use]
    pub fn next(self) -> Option<Generation> {
        self.0.checked_add(1).map(Generation)
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl FromStr for Generation {
    type Err = Unread;

    fn from_str(text: &str) -> Result<Self, Unread> {
        decimal(text, "generation")
            .and_then(|count| {
                u32::try_from(count).map_err(|_| Unread {
                    holds: "generation",
                })
            })
            .map(Self)
    }
}

/// The head of a log as someone saw it: its size and the root of its tree
/// (RFC 9162 section 2.1.1) -- the last checkpoint an entry's author saw,
/// or the one an epoch's statement keeps. Written as the size in decimal, a
/// space and the root in 64 lower-case hexadecimal digits, as the project
/// ledger writes its `after` (decision 0349).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// How many entries the log held.
    pub size: u64,
    /// The root of their tree.
    pub root: Hash,
}

impl Seen {
    /// The empty log's: no entry, the empty tree's root.
    #[must_use]
    pub const fn empty() -> Seen {
        Seen {
            size: 0,
            root: hash::EMPTY,
        }
    }
}

impl fmt::Display for Seen {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} {}",
            self.size,
            atomos_hexadecimal::encode(self.root)
        )
    }
}

impl FromStr for Seen {
    type Err = Unread;

    fn from_str(text: &str) -> Result<Self, Unread> {
        let holds = "log's head";
        let (size, root) = text.split_once(' ').ok_or(Unread { holds })?;
        let size = decimal(size, holds)?;
        let root: [u8; hash::SIZE] =
            atomos_hexadecimal::decode(root).map_err(|_| Unread { holds })?;
        Ok(Seen { size, root })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Account, Device, Generation, Node, Seen, Space, Unread, Version};

    /// Verifies: REQ-DRIVE-1. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn each_number_is_written_in_one_way_and_read_back_only_so() {
        // Technique: equivalence partitioning with boundary values over
        // the length, the case and the alphabet of a written number;
        // oracle: the one way of writing (decision 0349).
        let node = Node(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
        assert_eq!(node.to_string(), "0123456789abcdef0123456789abcdef");
        assert_eq!("0123456789abcdef0123456789abcdef".parse(), Ok(node));
        assert_eq!(Node::ROOT.to_string(), "0".repeat(32));
        for refused in [
            "0123456789ABCDEF0123456789ABCDEF",
            "123456789abcdef0123456789abcdef",
            "00123456789abcdef0123456789abcdef",
            "0123456789abcdeg0123456789abcdef",
            "+123456789abcdef0123456789abcdef",
            "",
        ] {
            assert_eq!(refused.parse::<Node>(), Err(Unread { holds: "node" }));
            assert!(refused.parse::<Space>().is_err());
            assert!(refused.parse::<Device>().is_err());
        }
        assert_eq!("0".parse(), Ok(Account(0)));
        assert_eq!("18446744073709551615".parse(), Ok(Account(u64::MAX)));
        for refused in ["", "01", "+1", "-1", "1 ", "18446744073709551616", "x"] {
            assert_eq!(refused.parse::<Account>(), Err(Unread { holds: "account" }));
            assert!(refused.parse::<Version>().is_err());
        }
        assert_eq!("4294967295".parse(), Ok(Generation(u32::MAX)));
        assert_eq!(
            "4294967296".parse::<Generation>(),
            Err(Unread {
                holds: "generation"
            })
        );
        assert_eq!(Generation(u32::MAX).next(), None);
        assert_eq!(Generation(4).next(), Some(Generation(5)));
    }

    /// Verifies: REQ-DRIVE-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_head_is_its_size_and_its_root_in_lower_case_digits() {
        // Technique: equivalence partitioning of a head's two parts;
        // oracle: the project ledger's `after` (decision 0349).
        let empty = "0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(Seen::empty().to_string(), empty);
        assert_eq!(empty.parse(), Ok(Seen::empty()));
        let refused = Unread {
            holds: "log's head",
        };
        for text in [
            "0 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
            "00 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "0 e3b0",
            "0",
            "0  e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ] {
            assert_eq!(text.parse::<Seen>(), Err(refused.clone()));
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DRIVE-1. Technique: property. Oracle: relation.
        #[test]
        fn every_value_reads_back_as_it_was_written(
            bits in any::<u128>(),
            count in any::<u64>(),
            generation in any::<u32>(),
            root in any::<[u8; 32]>(),
        ) {
            // Technique: property (a round trip over the whole domain);
            // oracle: the value itself.
            prop_assert_eq!(Space(bits).to_string().parse(), Ok(Space(bits)));
            prop_assert_eq!(Node(bits).to_string().parse(), Ok(Node(bits)));
            prop_assert_eq!(Device(bits).to_string().parse(), Ok(Device(bits)));
            prop_assert_eq!(Account(count).to_string().parse(), Ok(Account(count)));
            prop_assert_eq!(Version(count).to_string().parse(), Ok(Version(count)));
            prop_assert_eq!(
                Generation(generation).to_string().parse(),
                Ok(Generation(generation))
            );
            let seen = Seen { size: count, root };
            prop_assert_eq!(seen.to_string().parse(), Ok(seen));
        }
    }
}
