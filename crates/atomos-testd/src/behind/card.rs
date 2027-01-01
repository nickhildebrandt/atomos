// SPDX-License-Identifier: Apache-2.0

//! The card the devices behind a machine stand on, changed by `ip`, and the
//! lines said of them on the standard output. A booted machine alone has
//! the card (the network namespace behind a guest), which the scanners'
//! and the printers' QEMU acceptance change; on a host, `ip` refuses a card
//! it does not have, and says so.

use std::time::Duration;

use atomos_json::Value;

use super::{changed, monotonic, stamped};

/// How long `ip` is given to change the card.
const CHANGING: Duration = Duration::from_secs(30);

/// `fields` said on a line of its own, the moment now beside them.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn say(fields: &Value) {
    println!("{}", stamped(fields, monotonic()));
}

/// `ip` with `arguments`, which change the card.
///
/// # Errors
///
/// Where `ip` could not be run, or did not change the card: the command
/// and what it complained of.
pub(crate) fn ip(arguments: &[&str]) -> Result<(), String> {
    let argv: Vec<&str> = std::iter::once("ip")
        .chain(arguments.iter().copied())
        .collect();
    let ran = crate::answer::output_within(&argv, CHANGING)?;
    changed(&argv, ran.worked, &ran.said)
}

/// `card` given each of `addresses` -- `<address>/<prefix>`, as `ip` takes
/// them -- and set up: where the devices behind the machine stand.
///
/// # Errors
///
/// A card that could not be changed, as [`ip`] says it.
pub(crate) fn addressed(card: &str, addresses: &[String]) -> Result<(), String> {
    for address in addresses {
        ip(&["address", "add", address, "dev", card])?;
    }
    ip(&["link", "set", "dev", card, "up"])
}

#[cfg(test)]
mod tests {
    use super::addressed;

    // Requirement: the card is given each address and set up by `ip`, and
    // where `ip` refuses, the command is said with its complaint -- each
    // step's, for a card no machine has. Technique: error guessing -- a
    // card that is not there, with an address and with none. Oracle: the
    // command `ip` was asked.
    #[test]
    fn a_card_ip_cannot_change_is_refused_naming_the_command() {
        let why =
            addressed("atomos-nocard", &["192.0.2.1/24".to_owned()]).expect_err("no such card");
        assert!(
            why.starts_with("ip address add 192.0.2.1/24 dev atomos-nocard: "),
            "{why}"
        );
        let why = addressed("atomos-nocard", &[]).expect_err("no such card");
        assert!(
            why.starts_with("ip link set dev atomos-nocard up: "),
            "{why}"
        );
    }
}
