// SPDX-License-Identifier: Apache-2.0

//! The clock a machine serves over NTS, and the root it names.

use crate::common::projects::on;

#[test]
fn a_clock_served_over_nts_names_the_internal_ca_s_root_at_the_network_it_serves() {
    // Q-263: the keyring issues the certificate the clock's keys are agreed
    // under from an intermediate of the CA's root, which the vault keeps:
    // asked for at the first network the machine provides.
    let config = on(
        concat!(
            "domain: office.example.com\n",
            "networks:\n",
            "  - name: office\n",
            "    range: 192.168.10.0/24\n",
            "    vlan: 10\n",
            "  - name: wan\n",
            "    internet: exposed\n",
        ),
        concat!(
            "vault:\n",
            "  unlock: passphrase\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "networks:\n",
            "  - network: office\n",
            "    role: provider\n",
            "  - network: wan\n",
        ),
    )
    .expect("it parses");
    let references = config.references();
    let named: Vec<(&str, &str)> = references
        .iter()
        .map(|reference| (reference.field, &*reference.entry))
        .collect();
    assert_eq!(named, [("networks.role", "ca_root")]);
}

#[test]
fn a_clock_is_served_over_ntp_and_nts_on_each_network_the_machine_serves() {
    // Q-263, Q-278: a machine that serves a network has the instance's
    // domain, which the internal CA's certificates are for -- so the keys
    // of NTS are served beside plain NTP, on that network alone.
    let config = on(
        concat!(
            "domain: office.example.com\n",
            "networks:\n",
            "  - name: office\n",
            "    range: 192.168.10.0/24\n",
            "    vlan: 10\n",
            "  - name: wan\n",
            "    internet: exposed\n",
        ),
        concat!(
            "vault:\n",
            "  unlock: passphrase\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "networks:\n",
            "  - network: office\n",
            "    role: provider\n",
            "  - network: wan\n",
        ),
    )
    .expect("it parses");
    let opened: Vec<_> = atomos_config::openings::openings(&config)
        .into_iter()
        .filter(|opening| {
            matches!(
                opening.of(),
                atomos_config::openings::Of::Clock | atomos_config::openings::Of::ClockKeys
            )
        })
        .map(|opening| (opening.network().to_owned(), opening.port()))
        .collect();
    assert_eq!(
        opened,
        [
            ("office".to_owned(), atomos_config::schema::time::NTS_KE),
            ("office".to_owned(), 123),
        ]
    );
}
