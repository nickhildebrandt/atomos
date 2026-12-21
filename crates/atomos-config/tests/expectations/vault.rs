// SPDX-License-Identifier: Apache-2.0

//! The vault: the way it opens at boot and the secrets it gives.

use atomos_config::expectations::{Check, Level, derive};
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
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_journal::said(&error)))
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
                format!("vault:not_opened_stops_itself/{unlock}"),
                format!("vault:not_opened_falls_back/{unlock}"),
                format!("vault:network_never_waits/{unlock}"),
                "vault:known_to_networkmanager".to_owned(),
                "vault:holds/isp".to_owned(),
                "vault:holds_only".to_owned(),
            ],
            "{unlock}"
        );
        // The entry it refers to is in the vault the image carries, asked by
        // its name, which the file keeps in the clear -- and, the machine one
        // of a project, nothing else.
        assert_eq!(vault[6].origin.field, "networks.pppoe.password");
        let Check::CommandSucceeds { argv } = &vault[6].check else {
            panic!("{:?}", vault[6].check);
        };
        assert_eq!(argv, &["grep", "-qP", "^isp\\t", "/usr/lib/atomos/vault"]);
        for expectation in &vault[..5] {
            assert_eq!(
                expectation.origin.field, "vault.unlock",
                "{}",
                expectation.id
            );
        }
        // NetworkManager took the keyring, which the keyring says once it did;
        // pointing at the secret it is there for.
        assert_eq!(vault[5].origin.field, "networks.pppoe.password");
        assert_eq!(vault[5].level, Level::Three);
        let Check::CommandOutputContains { needle, .. } = &vault[5].check else {
            panic!("{:?}", vault[5].check);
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

    // A vault nothing opens at boot gives nothing, and a network with no
    // secret is given none.
    let sealed = derive(&vaulted("installation", "tpm"));
    assert!(
        sealed
            .iter()
            .all(|expectation| !expectation.id.starts_with("networks:secret_from_vault/")),
        "a TPM's vault is opened by nothing yet"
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

#[test]
fn a_vault_not_opened_stops_nothing_below_it_and_falls_back_on_trial() {
    // Each claim one property of the keyring's unit, and each one's breaker
    // that property as decision 0031 had it: the claim decided with
    // systemd's answer stood in for, healthy and as its own breaker leaves
    // it, and the others' breakers leaving it whole.
    use atomos_config::expectations::Breaker;
    let fallback = atomos_config::schema::update::FALLBACK;
    let healthy = [
        ("FailureAction", "none"),
        ("OnFailure", fallback),
        ("Before", "multi-user.target shutdown.target"),
    ];
    let broken: [(&str, &str, (&str, &str), String); 3] = [
        (
            "not_opened_stops_itself",
            "FailureAction=halt\n",
            ("FailureAction", "halt"),
            "atomos-keyring.service says FailureAction=halt: a vault that does not open stops \
             the base with it\n"
                .to_owned(),
        ),
        (
            "not_opened_falls_back",
            // A drop-in adds to a unit's dependencies and never takes one
            // away: the unit's own line taken out of it.
            "sed -i '/^OnFailure=/d' /etc/systemd/system/atomos-keyring.service",
            ("OnFailure", ""),
            format!(
                "atomos-keyring.service does not start {fallback} where it fails: a version on \
                 trial whose vault does not open is kept\n"
            ),
        ),
        (
            "network_never_waits",
            "Before=NetworkManager.service\n",
            ("Before", "nss-lookup.target NetworkManager.service"),
            "atomos-keyring.service is ordered before NetworkManager.service: the network \
             waits for the vault\n"
                .to_owned(),
        ),
    ];
    let derived = derive(&vaulted("vm", "hypervisor"));
    let directory = tempfile::tempdir().expect("a directory");
    let bin = directory.path().join("bin");
    std::fs::create_dir_all(&bin).expect("made");
    // `script` run where systemctl shows `shown` of each property.
    let decided = |script: &str, shown: &[(&str, &str)]| {
        let answers = shown
            .iter()
            .map(|(property, value)| format!("{property}) echo '{value}';;"))
            .collect::<Vec<_>>()
            .join(" ");
        atomos_testkit::executable::write(
            bin.join("systemctl"),
            format!("#!/bin/sh\ncase \"$3\" in {answers} esac\n"),
            0o755,
        );
        let ran = std::process::Command::new("sh")
            .arg("-c")
            .arg(script)
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .output()
            .expect("sh runs");
        (
            ran.status.success(),
            String::from_utf8_lossy(&ran.stdout).into_owned(),
        )
    };
    for (id, line, _, _) in &broken {
        let claim = derived
            .iter()
            .find(|expectation| expectation.id == format!("vault:{id}/hypervisor"))
            .unwrap_or_else(|| panic!("{id} claimed"));
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{:?}", claim.check);
        };
        assert_eq!(argv[..2], ["sh", "-c"]);
        let Breaker::Commands { breaks, .. } = &claim.breaker else {
            panic!("{id}: {:?}", claim.breaker);
        };
        assert!(breaks.contains(line), "{id}: {breaks}");
        assert_eq!(decided(&argv[2], &healthy), (true, String::new()), "{id}");
        for (other, _, (property, value), said) in &broken {
            let shown: Vec<_> = healthy
                .iter()
                .map(|&(name, healthy)| (name, if name == *property { *value } else { healthy }))
                .collect();
            let ran = decided(&argv[2], &shown);
            if other == id {
                assert_eq!(ran, (false, said.clone()), "{id}");
            } else {
                assert_eq!(ran, (true, String::new()), "{id} under {other}'s breaker");
            }
        }
    }
}
