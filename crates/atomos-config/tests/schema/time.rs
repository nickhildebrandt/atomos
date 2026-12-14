// SPDX-License-Identifier: Apache-2.0

//! The clock a machine serves over NTS, and the root it names.

use indoc::indoc;

use crate::common::projects::on;

#[test]
fn a_clock_served_over_nts_names_the_internal_ca_s_root_at_the_network_it_serves() {
    // Q-263: the keyring issues the certificate the clock's keys are agreed
    // under from an intermediate of the CA's root, which the vault keeps:
    // asked for at the first network the machine provides.
    let config = on(
        indoc! {"
            domain: office.example.com
            networks:
              - name: office
                range: 192.168.10.0/24
                vlan: 10
              - name: wan
                internet: exposed
        "},
        indoc! {"
            vault:
              unlock: passphrase
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
            networks:
              - network: office
                role: provider
              - network: wan
        "},
    )
    .expect("it parses");
    let references = config.references();
    let named: Vec<(&str, &str)> = references
        .iter()
        .map(|reference| (reference.field, &*reference.entry))
        .collect();
    assert_eq!(named, [("networks.role", "ca_root")]);
}
