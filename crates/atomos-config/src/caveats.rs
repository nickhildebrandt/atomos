// SPDX-License-Identifier: Apache-2.0

//! What a configuration may say and should not, said every time it is built.
//!
//! Not a refusal: the owner of the machine decided it, in so many words, for a
//! reason this project cannot see. But not silence either (§6a): `validate`
//! and `build` both say it as a warning, and the record of every build keeps
//! it.

use crate::schema::Config;

/// Every caveat this configuration carries, in a settled order.
#[must_use]
pub fn derive(config: &Config) -> Vec<String> {
    let mut out = Vec::new();
    // Isolated clients on a wire are apart only where they pass this machine
    // (Q-199): the switch between them is nobody's configuration here.
    for network in &config.networks {
        if let Some(clients) = &network.clients
            && clients.value == crate::schema::Clients::Isolated
            && !config.is_tunnel(network)
        {
            out.push(format!(
                "the clients of {:?} are isolated (networks.clients, line {}), and this machine \
                 keeps apart only what passes through it: the hosts on its wire reach each \
                 other through the switch, unless the switch keeps them apart",
                network.name.value,
                clients.defined.line()
            ));
        }
    }
    // Two names that lead to one id (Q-125): the second by name is given
    // another, and keeps it only while the first is there.
    for (name, own, given, holder) in crate::accounts::displaced(&config.users) {
        out.push(format!(
            "the account {name:?} has id {given} rather than {own}, the one its name leads to: \
             {holder:?} comes before it by name and leads there too. It keeps {given} while \
             {holder:?} is declared, and moves to {own} -- with its files on a pool now owned \
             by a number nobody has -- if {holder:?} goes"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn isolated_clients_on_a_wire_are_said_to_be_the_switch_s_as_well() {
        // Q-199: on a wire, isolation is the switch's job too, and the build
        // says so; a network of WireGuard's own has no wire to say it of.
        let wired = crate::parse(
            "w.yaml",
            "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
             address: 192.168.10.1/24\n    clients: isolated\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        )
        .expect("parses");
        let said = super::derive(&wired);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("through the switch"), "{}", said[0]);
        let together = crate::parse(
            "w.yaml",
            "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
             address: 192.168.10.1/24\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        )
        .expect("parses");
        assert_eq!(super::derive(&together), Vec::<String>::new());
    }

    #[test]
    fn a_kiosk_as_its_account_is_nothing_to_say() {
        let account = crate::parse(
            "k.yaml",
            "name: k\nusers:\n  - name: kiosk\n    service: true\nkiosk:\n  user: \
             kiosk\n  command: [/usr/bin/app]\n",
        )
        .expect("parses");
        assert_eq!(super::derive(&account), Vec::<String>::new());
    }

    #[test]
    fn an_account_given_another_id_than_its_own_is_said() {
        let config = crate::parse(
            "u.yaml",
            "name: gw\nusers:\n  - name: svcaal\n    service: true\n  - name: svcaai\n    \
             service: true\n",
        )
        .expect("parses");
        let said = super::derive(&config);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with("the account \"svcaal\" has id 506 rather than 505"),
            "{}",
            said[0]
        );
        assert!(said[0].contains("\"svcaai\" comes before it by name"));
    }
}
