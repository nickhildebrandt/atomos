// SPDX-License-Identifier: Apache-2.0

//! What the program told: the names it gave and the refusals it said, kept
//! in its state directory between two of its runs (decision 0076) -- so
//! that the lease that held a name keeps it, a name told no more is taken
//! back from the resolver, and a refusal is said once, and again only once
//! it stopped and came back.
//!
//! A line each, its words apart by single spaces:
//!
//! - `held <name> <address> <hardware address>|-`: a name given, and its
//!   lease's address and card -- the two that make it the lease that held it;
//! - `alias <name> <address>`: an alias answered, at its machine's lease;
//! - `said <name> <hardware address>|- <address> <reason>`: a refusal said.
//!
//! The program's own file, rebuilt at every start of the machine (decision
//! 0094, `state::REBUILT`): one that does not read is taken for none.

use std::fmt::Write as _;

use atomos_hardware_address::HardwareAddress;

use crate::policy::{Holder, Named, Reason, Refusal};

/// The file's name in the state directory.
pub const FILE: &str = "told";

/// `named` as the file holds it.
#[must_use]
pub fn written(named: &Named) -> String {
    let mut out = String::new();
    for (name, holder) in &named.holders {
        let _ = writeln!(
            out,
            "held {name} {} {}",
            holder.address,
            card(holder.hardware.as_ref())
        );
    }
    for (name, address) in &named.aliases {
        let _ = writeln!(out, "alias {name} {address}");
    }
    for refusal in &named.refusals {
        let _ = writeln!(
            out,
            "said {} {} {} {}",
            refusal.name,
            card(refusal.hardware.as_ref()),
            refusal.address,
            refusal.reason.word()
        );
    }
    out
}

/// A card as the file writes it: `-` for none.
fn card(hardware: Option<&HardwareAddress>) -> String {
    hardware.map_or_else(|| "-".to_owned(), HardwareAddress::to_string)
}

/// A card the file wrote, `-` none.
fn card_read(word: &str, malformed: Malformed) -> Result<Option<HardwareAddress>, Malformed> {
    match word {
        "-" => Ok(None),
        card => HardwareAddress::read(card).map(Some).map_err(|_| malformed),
    }
}

/// Why the file does not read: the first line that does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("line {line} is no line of what the program told")]
pub struct Malformed {
    /// The line, counted from one.
    pub line: usize,
}

/// `text`, the file, read.
///
/// # Errors
///
/// [`Malformed`], at the first line that does not read.
pub fn read(text: &str) -> Result<Named, Malformed> {
    let mut out = Named::default();
    for (index, line) in text.lines().enumerate() {
        let malformed = Malformed { line: index + 1 };
        match line.split(' ').collect::<Vec<_>>().as_slice() {
            ["held", name, address, card] => {
                out.holders.insert(
                    of(name, malformed)?,
                    Holder {
                        address: of(address, malformed)?,
                        hardware: card_read(card, malformed)?,
                    },
                );
            }
            ["alias", name, address] => {
                out.aliases
                    .insert(of(name, malformed)?, of(address, malformed)?);
            }
            ["said", name, card, address, reason] => {
                out.refusals.insert(Refusal {
                    name: of(name, malformed)?,
                    hardware: card_read(card, malformed)?,
                    address: of(address, malformed)?,
                    reason: Reason::of_word(reason).ok_or(malformed)?,
                });
            }
            _ => return Err(malformed),
        }
    }
    Ok(out)
}

/// `word` read as what it is.
fn of<T: std::str::FromStr>(word: &str, malformed: Malformed) -> Result<T, Malformed> {
    word.parse().map_err(|_| malformed)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::Ipv4Addr;

    use atomos_dns::name::Name;
    use atomos_hardware_address::HardwareAddress;
    use proptest::prelude::*;

    use super::{Malformed, read, written};
    use crate::policy::{Holder, Named, Reason, Refusal};

    fn name(text: &str) -> Name {
        text.parse()
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
    }

    #[test]
    fn what_was_told_is_written_a_line_each_and_read_back() {
        let named = Named {
            holders: BTreeMap::from([
                (
                    name("laptop.lan.example.com"),
                    Holder {
                        address: Ipv4Addr::new(192, 168, 10, 100),
                        hardware: Some(HardwareAddress([2, 0, 0, 0, 0, 1])),
                    },
                ),
                (
                    name("phone.lan.example.com"),
                    Holder {
                        address: Ipv4Addr::new(192, 168, 10, 104),
                        hardware: None,
                    },
                ),
            ]),
            aliases: BTreeMap::from([(name("desk.example.com"), Ipv4Addr::new(192, 168, 10, 101))]),
            refusals: BTreeSet::from([
                Refusal {
                    name: name("wpad.lan.example.com"),
                    hardware: Some(HardwareAddress([2, 0, 0, 0, 0, 0x4e])),
                    address: Ipv4Addr::new(192, 168, 10, 102),
                    reason: Reason::Never,
                },
                Refusal {
                    name: name("desk.lan.example.com"),
                    hardware: None,
                    address: Ipv4Addr::new(192, 168, 10, 103),
                    reason: Reason::Reserved,
                },
            ]),
        };
        let text = written(&named);
        assert_eq!(
            text,
            "held laptop.lan.example.com 192.168.10.100 02:00:00:00:00:01\n\
             held phone.lan.example.com 192.168.10.104 -\n\
             alias desk.example.com 192.168.10.101\n\
             said desk.lan.example.com - 192.168.10.103 reserved\n\
             said wpad.lan.example.com 02:00:00:00:00:4e 192.168.10.102 never\n"
        );
        assert_eq!(read(&text), Ok(named));
        assert_eq!(read(""), Ok(Named::default()));
    }

    #[test]
    fn a_line_that_does_not_read_is_named_by_its_number() {
        for (text, line) in [
            ("held a.example.com\n", 1),
            ("held a.example.com 192.168.10.1\n", 1),
            ("held a.example.com 192.168.10 -\n", 1),
            ("held a..example.com 192.168.10.1 -\n", 1),
            ("held a.example.com 192.168.10.1 02:00\n", 1),
            (
                "alias a.example.com 192.168.10.1\nalias b.example.com x\n",
                2,
            ),
            ("said a.example.com 02:00:00:00:00 192.168.10.1 never\n", 1),
            ("said a.example.com - 192.168.10.1 taken\n", 1),
            ("given a.example.com 192.168.10.1\n", 1),
        ] {
            assert_eq!(read(text), Err(Malformed { line }), "{text:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn whatever_was_told_reads_back_as_it_was(
            holders in proptest::collection::btree_map(
                "[a-z]{1,8}",
                (any::<u32>(), proptest::option::of(any::<[u8; 6]>())),
                0..5,
            ),
            aliases in proptest::collection::btree_map("[a-z]{1,8}", any::<u32>(), 0..5),
            refusals in proptest::collection::btree_set(
                ("[a-z]{1,8}", proptest::option::of(any::<[u8; 6]>()), any::<u32>(), 0_usize..4),
                0..5,
            ),
        ) {
            let reasons = [Reason::Never, Reason::Published, Reason::Reserved, Reason::Held];
            let named = Named {
                holders: holders
                    .iter()
                    .map(|(label, (address, hardware))| {
                        (
                            name(&format!("{label}.lan.example.com")),
                            Holder { address: Ipv4Addr::from(*address), hardware: hardware.map(HardwareAddress) },
                        )
                    })
                    .collect(),
                aliases: aliases
                    .iter()
                    .map(|(label, address)| (name(&format!("{label}.example.com")), Ipv4Addr::from(*address)))
                    .collect(),
                refusals: refusals
                    .iter()
                    .map(|(label, hardware, address, reason)| Refusal {
                        name: name(&format!("{label}.lan.example.com")),
                        hardware: hardware.map(HardwareAddress),
                        address: Ipv4Addr::from(*address),
                        reason: reasons[*reason],
                    })
                    .collect(),
            };
            prop_assert_eq!(read(&written(&named)), Ok(named));
        }

        #[test]
        fn the_reader_takes_any_input_without_a_panic(text in "\\PC{0,300}") {
            let _ = read(&text);
        }
    }
}
