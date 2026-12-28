// SPDX-License-Identifier: Apache-2.0

//! The vault: the way it opens at boot and the secrets it gives.

use atomos_config::expectations::{Check, Level, derive};
use indoc::indoc;

use super::check_of;
use super::common::claims::{claims, claims_on};
use super::common::projects::on;

/// The same, and one an administrator signs versions for: its boots are
/// counted, and its updater keeps a fallback (decision 0078).
fn vaulted_and_signed(target: &str, unlock: &str) -> atomos_config::schema::Config {
    let mut config = vaulted(target, unlock);
    config.published = Some(atomos_config::schema::update::Published {
        project: "office".to_owned(),
        at: atomos_config::error::Location { line: 1, column: 1 },
        administrators: Vec::new(),
        recovery: None,
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
    });
    config
}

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
        let config = vaulted("vm", unlock);
        let derived = derive(&config);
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
                "vault:ordered_after_the_bus".to_owned(),
                format!("vault:not_opened_stops_itself/{unlock}"),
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
        // After the system bus, as the machine's systemd loaded the unit:
        // the directive in force, not the file's text.
        assert_eq!(vault[2].level, Level::Two);
        let Check::CommandOutputContains { argv, needle } = &vault[2].check else {
            panic!("{:?}", vault[2].check);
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
        // Told the layout before the way, where a person is asked.
        let told = if unlock == "passphrase" {
            format!("--keyboard {} ", config.keyboard.value)
        } else {
            String::new()
        };
        assert_eq!(
            needle,
            &format!("argv[]=/usr/lib/atomos/atomos-keyring {told}{unlock} ;")
        );
    }
}

/// Requirement: decision 0152 §7 with decision 0078 -- a vault that does
/// not open starts the updater's fallback on a machine an administrator
/// signs versions for, whose updater keeps one, and is claimed to there.
/// Technique: equivalence partitioning over the ways a vault opens at
/// boot, the machine signed for. Oracle: the keyring module's unit, which
/// says `OnFailure=` on that machine alone (`systemd::Failed`).
#[test]
fn a_vault_on_a_machine_whose_versions_are_signed_is_claimed_to_fall_back() {
    for unlock in ["hypervisor", "passphrase"] {
        let derived = derive(&vaulted_and_signed("vm", unlock));
        let ids: Vec<&str> = derived
            .iter()
            .map(|expectation| expectation.id.as_str())
            .filter(|id| id.starts_with("vault:not_opened") || id.starts_with("vault:network"))
            .collect();
        assert_eq!(
            ids,
            [
                format!("vault:not_opened_stops_itself/{unlock}"),
                format!("vault:not_opened_falls_back/{unlock}"),
                format!("vault:network_never_waits/{unlock}"),
            ],
            "{unlock}"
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
                "vault:ordered_after_the_bus",
                "vault:not_opened_stops_itself/tpm",
                "vault:network_never_waits/tpm",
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
    let derived = derive(&vaulted_and_signed("vm", "hypervisor"));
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
        let ran = atomos_testkit::run::command("sh")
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
