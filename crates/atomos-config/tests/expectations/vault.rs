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
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)))
}

/// Verifies: REQ-VAULT-237. Technique: partition. Oracle: specification (the entry the
/// configuration refers to, `vault:holds/isp`, and `vault:holds_only`).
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
                "vault:ordered_after_the_bus".to_owned(),
                "vault:known_to_networkmanager".to_owned(),
                "vault:holds/isp".to_owned(),
                "vault:holds_only".to_owned(),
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
fn a_vault_the_tpm_opens_claims_its_seal_kept_in_full_and_its_moment_over() {
    // The TPM's way claims what the other ways do, and besides that the ESP
    // keeps the passphrase sealed in full and that the moment its seal opens
    // in is over (decisions 0065, 0258) -- on every target (Q-405).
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
                "vault:not_opened_halts/tpm",
                "vault:ordered_after_the_bus",
                "vault:known_to_networkmanager",
                "vault:sealed_in_full/tpm",
                "vault:sealed_moment_closed",
                "vault:holds/isp",
                "vault:holds_only",
            ],
            "{target}"
        );
        let sealed = derived
            .iter()
            .find(|expectation| expectation.id == "vault:sealed_in_full/tpm")
            .expect("claimed");
        assert_eq!(sealed.origin.field, "vault.unlock");
        assert_eq!(sealed.level, Level::Three, "what the running machine did");
        let Check::CommandSucceeds { argv } = &sealed.check else {
            panic!("{:?}", sealed.check);
        };
        let script = argv.last().expect("a script");
        for said in [
            atomos_config::schema::vault::SEALED,
            atomos_config::schema::vault::SEAL_UNIT,
            atomos_config::schema::vault::REFUSED,
            atomos_config::schema::vault::STAGED,
            atomos_config::schema::vault::OPEN_UNIT,
        ] {
            assert!(script.contains(said), "{said}: {script}");
        }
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

#[test]
fn a_vault_not_opened_halts_the_machine_and_starts_it_again_on_trial_alone() {
    let derived = derive(&vaulted("vm", "hypervisor"));
    let claim = derived
        .iter()
        .find(|expectation| expectation.id == "vault:not_opened_halts/hypervisor")
        .expect("claimed");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("{:?}", claim.check);
    };
    assert_eq!(argv[..2], ["sh", "-c"]);
    // Decided with systemd's answer stood in for, and the generator's
    // output under a directory of the test's own.
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let bin = at.join("bin");
    std::fs::create_dir_all(&bin).expect("made");
    let units = at.join("units");
    let script = argv[2].replace("/run/systemd/generator", &units.display().to_string());
    let decided = |action: &str, on_trial: bool| {
        atomos_testkit::executable::write(
            bin.join("systemctl"),
            format!("#!/bin/sh\necho 'FailureAction={action}'\n"),
            0o755,
        );
        let _ = std::fs::remove_dir_all(&units);
        if on_trial {
            let dropped = units.join("atomos-keyring.service.d");
            std::fs::create_dir_all(&dropped).expect("made");
            std::fs::write(
                dropped.join(atomos_config::schema::update::ON_TRIAL_NAMED),
                "",
            )
            .expect("written");
        }
        let ran = atomos_testkit::run::command("sh")
            .arg("-c")
            .arg(&script)
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .output()
            .expect("sh runs");
        (
            ran.status.success(),
            String::from_utf8_lossy(&ran.stdout).into_owned(),
        )
    };
    assert_eq!(decided("halt", false), (true, String::new()));
    assert_eq!(decided("reboot", true), (true, String::new()));
    assert_eq!(
        decided("reboot", false),
        (
            false,
            "atomos-keyring.service starts the machine again where the vault does not open, \
             and the version is not on trial\n"
                .to_owned()
        )
    );
    assert_eq!(
        decided("none", true),
        (
            false,
            "atomos-keyring.service says FailureAction=none: a vault that does not open does \
             not stop the machine\n"
                .to_owned()
        )
    );
}
