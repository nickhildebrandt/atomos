// SPDX-License-Identifier: Apache-2.0

//! The vault: the way it opens at boot and the secrets it gives.

use atomos_config::expectations::{Breaker, Check, Level, derive};
use indoc::indoc;

use super::check_of;
use super::common::claims::{claims, claims_on};
use super::common::projects::on;

/// A machine with one secret in its vault, opened `unlock` on `target`.
fn vaulted(target: &str, unlock: &str) -> atomos_config::schema::Config {
    on(
        "networks:\n  - name: wan\n    internet: none\n",
        &format!(
            "target: {target}\nnetworks:\n  - network: wan\n    pppoe:\n      username: u\n      \
             password: vault:isp\nvault:\n  unlock: {unlock}\n"
        ),
    )
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)))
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
                format!("vault:not_opened_degrades/{unlock}"),
                "vault:ordered_after_the_bus".to_owned(),
                "vault:known_to_networkmanager".to_owned(),
                "vault:holds/isp".to_owned(),
                "vault:holds_only".to_owned(),
                "vault:serves_without/NetworkManager.service".to_owned(),
                "vault:serves_without/nftables.service".to_owned(),
            ],
            "{unlock}"
        );
        // The entry it refers to is in the vault the image carries, asked by
        // its name, which the file keeps in the clear -- and, the machine one
        // of a project, nothing else.
        assert_eq!(vault[5].origin.field, "networks.pppoe.password");
        let Check::CommandSucceeds { argv } = &vault[5].check else {
            panic!("{:?}", vault[5].check);
        };
        assert_eq!(argv, &["grep", "-qP", "^isp\\t", "/usr/lib/atomos/vault"]);
        for expectation in &vault[..4] {
            assert_eq!(
                expectation.origin.field, "vault.unlock",
                "{}",
                expectation.id
            );
        }
        // NetworkManager took the keyring, which the keyring says once it did;
        // pointing at the secret it is there for.
        assert_eq!(vault[4].origin.field, "networks.pppoe.password");
        assert_eq!(vault[4].level, Level::Three);
        let Check::CommandOutputContains { needle, .. } = &vault[4].check else {
            panic!("{:?}", vault[4].check);
        };
        assert_eq!(needle, "NetworkManager asks it for its networks' secrets");
        // After the system bus, as the machine's systemd loaded the unit:
        // the directive in force, not the file's text.
        assert_eq!(vault[3].level, Level::Two);
        let Check::CommandOutputContains { argv, needle } = &vault[3].check else {
            panic!("{:?}", vault[3].check);
        };
        assert_eq!(
            argv,
            &[
                "systemctl",
                "show",
                "--property=After",
                "atomos-keyring.service"
            ]
        );
        assert_eq!(needle, "dbus.service");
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
fn a_vault_the_tpm_opens_claims_its_seal_kept_and_its_moment_over() {
    // The TPM's way claims what the other ways do, and besides that the ESP
    // keeps the vault's seal and that the moment its seal opens in is over
    // (decisions 0065, 0258 as amended 2026-12-23) -- on every target
    // (Q-405).
    for target in ["installation", "vm"] {
        let derived = derive(&vaulted(target, "tpm"));
        let ids: Vec<&str> = derived
            .iter()
            .filter(|expectation| expectation.id.starts_with("vault:"))
            .map(|expectation| expectation.id.as_str())
            .collect();
        assert_eq!(
            ids,
            [
                "vault:held_open/tpm",
                "vault:opened_by/tpm",
                "vault:not_opened_degrades/tpm",
                "vault:known_to_networkmanager",
                "vault:sealed/tpm",
                "vault:sealed_moment_closed",
                "vault:holds/isp",
                "vault:holds_only",
                "vault:serves_without/NetworkManager.service",
                "vault:serves_without/nftables.service",
            ],
            "{target}"
        );
        let sealed = derived
            .iter()
            .find(|expectation| expectation.id == "vault:sealed/tpm")
            .expect("claimed");
        assert_eq!(sealed.origin.field, "vault.unlock");
        assert_eq!(sealed.level, Level::Three, "what the running machine keeps");
        let Check::CommandSucceeds { argv } = &sealed.check else {
            panic!("{:?}", sealed.check);
        };
        assert_eq!(argv, &["test", "-s", atomos_config::schema::vault::SEALED]);
    }
    // A machine without a vault claims none.
    let derived = claims("");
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

    let wireless = claims_on(
        indoc! {"
            networks:
              - name: office
                internet: none
                wifi:
                  ssid: Office
                  passphrase: vault:office-wifi
            sites:
              - name: office
                timezone: Europe/Vienna
        "},
        indoc! {"
            target: vm
            hardware: [wifi]
            networks:
              - network: office
            vault:
              unlock: passphrase
        "},
    );
    let Check::CommandOutputContains { needle, .. } =
        check_of(&wireless, "networks:secret_from_vault/office")
    else {
        panic!("the passphrase's claim says what the keyring says");
    };
    assert_eq!(
        needle,
        "NetworkManager was given the secret of office, 802-11-wireless-security.psk\n"
    );

    // The TPM's vault gives the secret as every other way's does, and a
    // network with no secret is given none.
    let sealed = derive(&vaulted("installation", "tpm"));
    assert!(
        sealed
            .iter()
            .any(|expectation| expectation.id == "networks:secret_from_vault/wan"),
        "a TPM's vault gives its secrets"
    );
    let two = claims_on(
        "networks:\n  - name: lan\n    internet: none\n  - name: wan\n    internet: none\n",
        "networks:\n  - network: lan\n  - network: wan\n    pppoe:\n      username: u\n      \
         password: vault:isp\nvault:\n  unlock: passphrase\n",
    );
    let given: Vec<&str> = two
        .iter()
        .map(|expectation| expectation.id.as_str())
        .filter(|id| id.starts_with("networks:secret_from_vault/"))
        .collect();
    assert_eq!(given, ["networks:secret_from_vault/wan"]);
}

/// Requirement: Q-499 and roadmap M7.34 -- a vault that does not open never
/// takes the machine down: the keyring's unit asks systemd for nothing as
/// it fails. Technique: specification-based, the claim's check and its
/// breaker. Oracle: systemd.unit(5) -- `none` is `FailureAction=`'s
/// default -- and the breaker, the halt of decision 0031.
#[test]
fn a_vault_not_opened_is_claimed_to_take_nothing_down_and_broken_by_a_halt() {
    let derived = derive(&vaulted("vm", "hypervisor"));
    let claim = derived
        .iter()
        .find(|expectation| expectation.id == "vault:not_opened_degrades/hypervisor")
        .expect("claimed");
    let Check::CommandOutputContains { argv, needle } = &claim.check else {
        panic!("{:?}", claim.check);
    };
    assert_eq!(
        argv,
        &[
            "systemctl",
            "show",
            "--property=FailureAction",
            "atomos-keyring.service"
        ]
    );
    assert_eq!(needle, "FailureAction=none");
    let Breaker::Commands { breaks, .. } = &claim.breaker else {
        panic!("{:?}", claim.breaker);
    };
    assert!(breaks.contains("atomos-keyring.service.d"), "{breaks}");
    assert!(breaks.contains("FailureAction=halt"), "{breaks}");
}

/// Requirement: Q-499 and roadmap M7.34 -- what needs no secret runs
/// whether the vault opened or not: the network's backend and the firewall
/// where there are networks, the resolver where the machine serves one,
/// each claimed to be behind no gate and broken by a drop-in that puts it
/// behind the vault's. Technique: equivalence partitioning over a machine
/// that serves no network and one that does. Oracle: the brief's list --
/// the LAN, DHCP's and DNS's networks, the firewall -- and systemd's
/// `Requires=` and `After=` as `systemctl show` lists them.
#[test]
fn what_needs_no_secret_is_claimed_to_serve_without_the_vault_and_broken_behind_its_gate() {
    let units = |config| -> Vec<String> {
        derive(&config)
            .iter()
            .filter_map(|expectation| expectation.id.strip_prefix("vault:serves_without/"))
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(
        units(vaulted("vm", "hypervisor")),
        ["NetworkManager.service", "nftables.service"]
    );
    let serving = on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: lan
                vlan: 10
                range: 192.168.10.0/24
        "},
        indoc! {"
            target: vm
            vault:
              unlock: hypervisor
            networks:
              - network: lan
                role: provider
        "},
    )
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    assert_eq!(
        units(serving),
        [
            "NetworkManager.service",
            "nftables.service",
            "unbound.service"
        ]
    );
    let derived = derive(&vaulted("vm", "hypervisor"));
    let claim = derived
        .iter()
        .find(|expectation| expectation.id == "vault:serves_without/nftables.service")
        .expect("claimed");
    assert_eq!(claim.level, Level::Two);
    let Check::CommandOutputExcludes { argv, needle } = &claim.check else {
        panic!("{:?}", claim.check);
    };
    assert_eq!(
        argv,
        &[
            "systemctl",
            "show",
            "--property=Requires",
            "--property=After",
            "nftables.service"
        ]
    );
    assert_eq!(needle, "atomos-vault-opened.service");
    let Breaker::Commands { breaks, .. } = &claim.breaker else {
        panic!("{:?}", claim.breaker);
    };
    assert!(breaks.contains("nftables.service.d"), "{breaks}");
    assert!(
        breaks.contains("Requires=atomos-vault-opened.service"),
        "{breaks}"
    );
}
