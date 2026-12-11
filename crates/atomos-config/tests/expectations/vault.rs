// SPDX-License-Identifier: Apache-2.0

//! The vault: the way it opens at boot and the secrets it gives.

use atomos_config::expectations::{Check, Level, derive};
use indoc::indoc;

use super::{check_of, config};

/// A machine with one secret in its vault, opened `unlock` on `target`.
fn vaulted(target: &str, unlock: &str) -> atomos_config::schema::Config {
    config(&format!(
        "name: gw\ntarget: {target}\nnetworks:\n  - name: wan\n    role: consumer\n    \
         address: pppoe\n    pppoe:\n      username: u\n      password: vault:isp\n\
         vault:\n  unlock: {unlock}\n"
    ))
}

#[test]
fn a_vault_that_opens_at_boot_is_claimed_open_by_its_one_way() {
    for unlock in ["hypervisor", "passphrase"] {
        let derived = derive(&vaulted("vm", unlock));
        let vault: Vec<_> = derived
            .iter()
            .filter(|expectation| expectation.id.starts_with("vault:"))
            .collect();
        let ids: Vec<&str> = vault
            .iter()
            .map(|expectation| expectation.id.as_str())
            .collect();
        assert_eq!(
            ids,
            [
                format!("vault:held_open/{unlock}"),
                format!("vault:opened_by/{unlock}"),
                format!("vault:not_opened_halts/{unlock}"),
                "vault:known_to_networkmanager".to_owned(),
                "vault:holds/isp".to_owned(),
            ],
            "{unlock}"
        );
        // The entry it refers to is in the vault the image carries, asked by
        // its name, which the file keeps in the clear; a single file's vault
        // is the configuration's whole, so nothing is claimed of what else.
        assert_eq!(vault[4].origin.field, "networks.pppoe.password");
        let Check::CommandSucceeds { argv } = &vault[4].check else {
            panic!("{:?}", vault[4].check);
        };
        assert_eq!(argv, &["grep", "-qP", "^isp\\t", "/usr/lib/atomos/vault"]);
        for expectation in &vault[..3] {
            assert_eq!(
                expectation.origin.field, "vault.unlock",
                "{}",
                expectation.id
            );
        }
        // NetworkManager took the keyring, which the keyring says once it did;
        // pointing at the secret it is there for.
        assert_eq!(vault[3].origin.field, "networks.pppoe.password");
        assert_eq!(vault[3].level, Level::Three);
        let Check::CommandOutputContains { needle, .. } = &vault[3].check else {
            panic!("{:?}", vault[3].check);
        };
        assert_eq!(needle, "NetworkManager asks it for its networks' secrets");
        // Held open is what the running keyring says, not what a file says.
        assert_eq!(vault[0].level, Level::Three);
        let Check::CommandOutputContains { needle, .. } = &vault[1].check else {
            panic!("{:?}", vault[1].check);
        };
        assert_eq!(
            needle,
            &format!("argv[]=/usr/lib/atomos/atomos-keyring {unlock} ;")
        );
    }
}

#[test]
fn a_vault_nothing_opens_at_boot_yet_makes_no_claim_it_could_not_keep() {
    // A TPM opens what the installer seals, and the installer is not built.
    let derived = derive(&vaulted("installation", "tpm"));
    assert!(
        derived
            .iter()
            .all(|expectation| !expectation.id.starts_with("vault:")),
        "{:?}",
        derived
            .iter()
            .map(|expectation| &expectation.id)
            .collect::<Vec<_>>()
    );
    let derived = derive(&config("name: gw\n"));
    assert!(
        derived
            .iter()
            .all(|expectation| !expectation.id.starts_with("vault:"))
    );
}

#[test]
fn a_network_s_secret_is_claimed_given_by_the_vault_where_it_opens_at_boot() {
    // What the keyring says each time it answers NetworkManager: the network
    // and the setting, never the secret.
    let derived = derive(&vaulted("vm", "hypervisor"));
    let claim = derived
        .iter()
        .find(|expectation| expectation.id == "networks:secret_from_vault/wan")
        .expect("the PPPoE password's claim");
    assert_eq!(claim.level, Level::Three, "what the running keyring did");
    assert_eq!(claim.origin.field, "networks.pppoe.password");
    let Check::CommandOutputContains { argv, needle } = &claim.check else {
        panic!("{:?}", claim.check);
    };
    assert_eq!(argv[0], "journalctl");
    assert!(
        argv.iter()
            .any(|word| word == "--unit=atomos-keyring.service"),
        "{argv:?}"
    );
    assert_eq!(
        needle,
        "NetworkManager was given the secret of wan, pppoe.password\n"
    );

    let wireless = derive(&config(indoc! {"
        name: laptop
        target: vm
        drivers: [wifi]
        networks:
          - name: office
            role: consumer
            address: dhcp
            wlan:
              ssid: Office
              passphrase: vault:office-wifi
        vault:
          unlock: passphrase
    "}));
    let Check::CommandOutputContains { needle, .. } =
        check_of(&wireless, "networks:secret_from_vault/office")
    else {
        panic!("the passphrase's claim says what the keyring says");
    };
    assert_eq!(
        needle,
        "NetworkManager was given the secret of office, 802-11-wireless-security.psk\n"
    );

    // A vault nothing opens at boot gives nothing, and a network with no
    // secret is given none.
    let sealed = derive(&vaulted("installation", "tpm"));
    assert!(
        sealed
            .iter()
            .all(|expectation| !expectation.id.starts_with("networks:secret_from_vault/")),
        "a TPM's vault is opened by nothing yet"
    );
    let two = derive(&config(
        "name: gw\nnetworks:\n  - name: lan\n    role: consumer\n    address: dhcp\n  - \
         name: wan\n    role: consumer\n    address: pppoe\n    pppoe:\n      \
         username: u\n      password: vault:isp\nvault:\n  unlock: passphrase\n",
    ));
    let given: Vec<&str> = two
        .iter()
        .map(|expectation| expectation.id.as_str())
        .filter(|id| id.starts_with("networks:secret_from_vault/"))
        .collect();
    assert_eq!(given, ["networks:secret_from_vault/wan"]);
}
