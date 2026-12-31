// SPDX-License-Identifier: MIT OR Apache-2.0

//! The kernel itself as the oracle of a card's name: a dummy card of a
//! network of the test's own (`atomos_testkit::network_namespace::
//! administered`) renamed to each name of a corpus over route netlink, the
//! bytes handed as they are, and the name the kernel then holds for its
//! index read back (`if_nameindex(3)`).
//!
//! The corpus is every byte but NUL between two letters, and the same at
//! either end for the bytes the kernel reads as white space; every length
//! from none to sixteen; the words the kernel reserves and their
//! neighbours; numbers; and a name of the kernel's `%d` form, which it
//! takes as a pattern and names the card by another name. A NUL is not
//! asked: it ends the netlink string the name is handed in, and the kernel
//! would be asked of the bytes before it.
//!
//! Two rules are held: the kernel's, as `tests/common/kernel.rs` writes
//! it, is exactly what the kernel takes; and every name the reader takes,
//! the kernel names the card by as it is, and finds the card by again
//! through the call every caller asks a card's index with.

use std::os::unix::ffi::OsStrExt as _;
use std::process::ExitCode;

use atomos_interface_name::InterfaceName;
use atomos_netlink::InfoKind;
use atomos_syscall::net::{AddressFamily, SocketType};
use atomos_syscall_process::Errno;
use atomos_testkit::card;
use atomos_testkit::network_namespace::Test;

#[path = "common/kernel.rs"]
mod kernel;

fn main() -> ExitCode {
    // One test: the names are the namespace's, and two tests at once
    // would rename their cards to the same names.
    atomos_testkit::network_namespace::administered(&[Test {
        name: "the_kernel_takes_exactly_its_rule_and_names_a_card_by_each_name_the_reader_takes",
        body: the_kernel_takes_exactly_its_rule_and_names_a_card_by_each_name_the_reader_takes,
    }])
}

/// The names the kernel is asked of.
fn corpus() -> Vec<Vec<u8>> {
    let mut corpus: Vec<Vec<u8>> = (1..=u8::MAX).map(|byte| vec![b'x', byte, b'y']).collect();
    for space in [b'\t', b'\n', 0x0b, 0x0c, b'\r', b' ', 0xa0] {
        corpus.push(vec![space, b'x']);
        corpus.push(vec![b'x', space]);
    }
    corpus.extend((0..=16).map(|length| vec![b'n'; length]));
    for word in [
        ".", "..", "...", ".n", "n.", "all", "ALL", "all0", "default", "Default", "0", "42", "007",
        "+5", "-5", "0x1f", "0o7", "0b1", "1.2", "x%dy", "%d", "n%",
    ] {
        corpus.push(word.as_bytes().to_vec());
    }
    corpus
}

/// A dummy card of the test's own, named `name`, and its index.
fn probe(name: &str) -> u32 {
    card::made(name, InfoKind::Dummy)
        .and_then(|()| card::observed(name))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .index
}

/// The name the kernel holds for the card of `index`.
fn held(index: u32) -> Vec<u8> {
    atomos_syscall::net::netdevice::interfaces()
        .unwrap_or_else(|error| panic!("the cards: {}", atomos_error::said(&error)))
        .into_iter()
        .find(|card| card.index == index)
        .map_or_else(
            || panic!("no card of index {index}"),
            |card| card.name.as_bytes().to_vec(),
        )
}

/// Whether the kernel names the card of `index` by `name`, as it is, when
/// asked to. A name it refuses is answered `EINVAL` by its rule, or
/// `ERANGE` by netlink's bound on the attribute (fifteen bytes and the
/// NUL).
fn named(index: u32, name: &[u8]) -> bool {
    match card::renamed(index, name) {
        Ok(()) => held(index) == name,
        Err(error) => {
            assert!(
                matches!(
                    Errno::from_io_error(&error),
                    Some(Errno::INVAL | Errno::RANGE)
                ),
                "`{}`: {}",
                name.escape_ascii(),
                atomos_error::said(&error)
            );
            false
        }
    }
}

/// Verifies: REQ-NET-869, REQ-NET-871. Technique: partition over every
/// byte, length and reserved word. Oracle: the kernel, a card renamed in a
/// network of the test's own: the name it then holds, and the index it
/// answers `SIOCGIFINDEX` with for a name laid into its field.
fn the_kernel_takes_exactly_its_rule_and_names_a_card_by_each_name_the_reader_takes() {
    let index = probe("probe0");
    let asking = atomos_syscall::net::socket(AddressFamily::INET, SocketType::DGRAM, None)
        .unwrap_or_else(|error| panic!("a socket: {}", atomos_error::said(&error)));
    let mut taken = 0;
    for name in corpus() {
        let shown = name.escape_ascii();
        assert_eq!(named(index, &name), kernel::takes(&name), "`{shown}`");
        let Ok(read) = InterfaceName::read(&name) else {
            continue;
        };
        assert!(kernel::takes(&name), "{read}");
        assert_eq!(
            atomos_syscall_process::netdevice::name_to_index(&asking, &read),
            Ok(index),
            "{read}"
        );
        taken += 1;
    }
    // Every printable byte but the three, between letters; the names of
    // every length but none and sixteen; and of the words and numbers,
    // the neighbours.
    assert_eq!(taken, 91 + 15 + 7);
}
