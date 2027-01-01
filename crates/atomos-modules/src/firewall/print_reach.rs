// SPDX-License-Identifier: Apache-2.0

//! The print service's wall (D-20261224-1340-2; brief printdevices item 3):
//! the rules of the output chain that hold what the print service's own
//! account sends to its devices, on IPP's port, and to the machine's own
//! resolver, on the loopback, where a device is written by its name -- and the set of its
//! devices and the counter of what they drop. The second wall behind the
//! unit's own (`IPAddressAllow=`), from the one derivation both are written
//! from ([`atomos_config::printing::reach`]): what the kernel's control
//! group drops, the ruleset counts before it, by the account, which
//! nftables reads as its number from the image's account database as the
//! ruleset loads.

use std::fmt::Write as _;

use atomos_config::printing::{self, PRINTD_ACCOUNT};
use atomos_config::schema::Config;
use atomos_config::schema::hardcopy::IPP_PORT;
use atomos_dns::PORT as CLEAR_PORT;

/// The set of the print service's devices: each its address, or a name's
/// network's range.
pub(crate) const DEVICES: &str = "printing.devices";

/// The counter of what the print service's account sent anywhere else.
pub(crate) const REFUSED: &str = "printing.refused";

/// The print service's wall, where the machine provides the print
/// service: the table's set and counter, and the output chain's rules.
#[derive(Debug, PartialEq, Eq, Default)]
pub(super) struct Walled {
    /// The set of its devices and the counter of what is dropped.
    pub(super) declared: String,
    /// The output chain's rules.
    pub(super) rules: String,
}

/// What the print service of `config` reaches, and nothing else: its
/// devices on IPP's port, the machine's own resolver where a device is
/// written by its name; anything else its account sends counted and
/// dropped. Nothing where it provides no print service, nor while no
/// image carries it ([`printing::prints`]): its account, which the rules
/// name, is then in none.
pub(super) fn walled(config: &Config) -> Walled {
    if printing::prints(config).is_none() {
        return Walled::default();
    }
    walled_of(&printing::reach(config))
}

/// The wall of a print service that reaches `reach`: nothing where it
/// reaches no device.
fn walled_of(reach: &printing::Reach) -> Walled {
    if reach.devices.is_empty() {
        return Walled::default();
    }
    let elements: Vec<String> = reach
        .devices
        .iter()
        .map(|(address, length)| format!("{address}/{length}"))
        .collect();
    let asker = format!("meta skuid \"{PRINTD_ACCOUNT}\" ");
    let mut rules = format!(
        "\n\t\t# The print service's reach: its devices on IPP's port, and nothing\n\
         \t\t# else -- anything else counted and dropped.\n\
         \t\t{asker}ip daddr @{DEVICES} tcp dport {IPP_PORT} accept\n"
    );
    for (resolver, length) in &reach.resolvers {
        let _ = writeln!(
            rules,
            "\t\t{asker}ip daddr {resolver}/{length} meta l4proto {{ tcp, udp }} th dport \
             {CLEAR_PORT} accept"
        );
    }
    let _ = writeln!(rules, "\t\t{asker}counter name \"{REFUSED}\" drop");
    Walled {
        declared: format!(
            "\t# The devices the print service serves, and what its account sent\n\
             \t# anywhere else.\n\
             \tset {DEVICES} {{\n\t\ttype ipv4_addr\n\t\tflags interval\n\
             \t\telements = {{ {} }}\n\t}}\n\n\
             \tcounter {REFUSED} {{\n\t}}\n\n",
            elements.join(", ")
        ),
        rules,
    }
}

#[cfg(test)]
mod tests {
    use core::net::Ipv4Addr;

    use atomos_config::printing::{RESOLVER, Reach};

    use super::{Walled, walled_of};

    /// Verifies: D-20261224-1340-2 (the print service's account sends to
    /// its devices on IPP's port and to the machine's own resolver alone,
    /// the rest counted and dropped). Technique: partition -- no device,
    /// devices by their addresses, a name asked of the loopback resolver.
    /// Oracle: the rules as nftables reads them, written out by hand.
    #[test]
    fn the_wall_lets_its_account_reach_its_devices_and_its_resolver_alone() {
        assert_eq!(walled_of(&Reach::default()), Walled::default());
        let walled = walled_of(&Reach {
            devices: vec![
                (Ipv4Addr::new(10, 231, 0, 20), 32),
                (Ipv4Addr::new(10, 232, 0, 0), 24),
            ],
            resolvers: vec![RESOLVER],
        });
        assert!(
            walled
                .declared
                .contains("elements = { 10.231.0.20/32, 10.232.0.0/24 }"),
            "{}",
            walled.declared
        );
        assert!(walled.declared.contains("counter printing.refused {"));
        assert_eq!(
            walled.rules.lines().skip(3).collect::<Vec<_>>(),
            [
                "\t\tmeta skuid \"atomos-printd\" ip daddr @printing.devices tcp dport 631 accept",
                "\t\tmeta skuid \"atomos-printd\" ip daddr 127.0.0.1/32 meta l4proto { tcp, udp } \
                 th dport 53 accept",
                "\t\tmeta skuid \"atomos-printd\" counter name \"printing.refused\" drop",
            ]
        );
    }
}
