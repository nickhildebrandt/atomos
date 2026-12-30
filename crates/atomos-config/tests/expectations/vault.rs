// SPDX-License-Identifier: Apache-2.0

//! The vault: the way it opens at boot and the secrets it gives.

use atomos_config::expectations::{Breaker, Check, Level, derive};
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
    // The passphrase's way, on every target; the TPM's claims these but
    // the order after the bus, and its seal besides
    // (`a_vault_the_tpm_opens_claims_its_seal_kept_and_its_moment_over`).
    let unlock = "passphrase";
    for target in ["installation", "vm"] {
        let config = vaulted(target, unlock);
        let derived = derive(&config);
        // Beside them, an installation's -- whose console is its screen --
        // claims the serial line's agent asks too, judged by a test of its
        // own (`a_passphrase_is_claimed_asked_on_the_serial_line_where_the_console_is_the_screen`).
        let vault: Vec<_> = derived
            .iter()
            .filter(|expectation| {
                expectation.id.starts_with("vault:")
                    && !expectation
                        .id
                        .starts_with("vault:asked_on_the_serial_line/")
            })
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
                "vault:serves_without/NetworkManager.service".to_owned(),
                "vault:serves_without/nftables.service".to_owned(),
            ],
            "{target}"
        );
        // The entry it refers to is in the vault the image carries, asked by
        // its name, which the file keeps in the clear -- and, the machine one
        // of a project, nothing else.
        assert_eq!(vault[6].origin.field(), "networks.pppoe.password");
        let Check::CommandSucceeds { argv } = &vault[6].check else {
            panic!("{:?}", vault[6].check);
        };
        assert_eq!(*argv, ["grep", "-qP", "^isp\\t", "/usr/lib/atomos/vault"]);
        for expectation in &vault[..5] {
            assert_eq!(
                expectation.origin.field(),
                "vault.unlock",
                "{}",
                expectation.id
            );
        }
        // NetworkManager took the keyring, which the keyring says once it did;
        // pointing at the secret it is there for.
        assert_eq!(vault[5].origin.field(), "networks.pppoe.password");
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
            *argv,
            [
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
        // Told the layout before the way, as a person is asked.
        let told = format!("--keyboard {} ", config.keyboard.value);
        assert_eq!(
            needle,
            &format!("argv[]=/usr/lib/atomos/atomos-keyring {told}{unlock} ;")
        );
    }
}

/// Verifies: REQ-VAULT-87. Technique: decision-table -- the two targets,
/// where a person opens the vault at boot. Oracle:
/// decision 0031 and Q-115, "an image whose console is not the serial line
/// runs systemd's own agent on `ttyS0` as well" -- a virtual machine's
/// console is the serial line (Q-075), an installed machine's its screen
/// -- and a script run by `sh` (its decisions below), the line its
/// argument, the agent's path unit stopped to break it.
#[test]
fn a_passphrase_is_claimed_asked_on_the_serial_line_where_the_console_is_the_screen() {
    for (target, unlock, asked) in [
        ("installation", "passphrase", true),
        ("vm", "passphrase", false),
    ] {
        let derived = derive(&vaulted(target, unlock));
        let claimed: Vec<_> = derived
            .iter()
            .filter(|expectation| expectation.id.starts_with("vault:asked_on_the_serial_line"))
            .collect();
        assert_eq!(claimed.len(), usize::from(asked), "{target}, {unlock}");
        let Some(claim) = claimed.first() else {
            continue;
        };
        assert_eq!(claim.id, "vault:asked_on_the_serial_line/passphrase");
        assert_eq!(claim.level, Level::Three);
        assert_eq!(claim.origin.field(), "vault.unlock");
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{:?}", claim.check);
        };
        assert_eq!(argv[..2], ["sh", "-c"]);
        assert_eq!(argv[3..], ["sh", "/dev/ttyS0"]);
        assert!(
            argv[2].starts_with("unit=atomos-ask-password-serial.path; "),
            "{}",
            argv[2]
        );
        let atomos_config::expectations::Breaker::Stopped(stopped) = &claim.breaker else {
            panic!("{:?}", claim.breaker);
        };
        assert_eq!(
            (stopped.units.as_slice(), stopped.breaks.as_deref()),
            (&["atomos-ask-password-serial.path".to_owned()][..], None)
        );
    }
}

/// Whether the check of `vault:asked_on_the_serial_line/passphrase` holds
/// where systemd says the agent's path unit is `state` and its condition
/// was `condition`, evaluated at `when` (empty for never), the first serial
/// line there if `line_there`, and what it says: its script run by `sh`,
/// `systemctl` stood in for by one that answers those, the line a path of
/// the test's own.
fn asked_on_the_line_decided(
    state: &str,
    (condition, when): (&str, &str),
    line_there: bool,
) -> (bool, String) {
    let derived = derive(&vaulted("installation", "passphrase"));
    let claim = derived
        .iter()
        .find(|expectation| expectation.id == "vault:asked_on_the_serial_line/passphrase")
        .expect("claimed");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("{:?}", claim.check);
    };
    let directory = tempfile::tempdir().expect("a directory");
    let bin = directory.path().join("bin");
    std::fs::create_dir_all(&bin).expect("made");
    atomos_testkit::executable::write(
        bin.join("systemctl"),
        format!(
            "#!/bin/sh\ntest \"$4\" = atomos-ask-password-serial.path || exit 3\n\
             case \"$2\" in --property=ActiveState) echo {state};; \
             --property=ConditionResult) echo {condition};; \
             --property=ConditionTimestamp) echo '{when}';; *) exit 4;; esac\n"
        ),
        0o755,
    );
    let line = directory.path().join("ttyS0");
    if line_there {
        std::fs::write(&line, "").expect("written");
    }
    let ran = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..4])
        .arg(&line)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .output()
        .expect("sh runs");
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stdout).into_owned(),
    )
}

/// Verifies: REQ-VAULT-87. Technique: decision-table, the agent's path
/// unit active. Oracle: systemd.unit(5) -- an active path unit watches,
/// whether its line is there or not (it is, for it to have started).
#[test]
fn the_serial_line_s_agent_active_holds_the_claim() {
    assert_eq!(
        asked_on_the_line_decided("active", ("yes", EVALUATED), true),
        (true, String::new())
    );
}

/// Verifies: REQ-VAULT-87. Technique: decision-table, the agent's path
/// unit skipped by its condition and no first serial line. Oracle: the
/// coordinator's ruling of 2026-12-28 -- a machine without the line asks
/// nothing on it, and its agent's path unit is skipped by design.
#[test]
fn the_serial_line_s_agent_skipped_where_the_line_is_absent_holds_the_claim() {
    assert_eq!(
        asked_on_the_line_decided("inactive", ("no", EVALUATED), false),
        (true, String::new())
    );
}

/// When systemd evaluated a unit's condition, as `systemctl show` says it.
const EVALUATED: &str = "Mon 2026-12-28 10:08:01 CET";

/// Verifies: REQ-VAULT-87. Technique: decision-table, the agent's path
/// unit skipped although the line is there, and stopped (the breaker's
/// state) with its condition met. Oracle: the coordinator's ruling of 2026-12-28
/// -- a unit skipped although the port is there fails -- and the breaker,
/// which stops the unit.
#[test]
fn the_serial_line_s_agent_skipped_or_stopped_where_the_line_is_there_fails_the_claim() {
    let (held, said) = asked_on_the_line_decided("inactive", ("no", EVALUATED), true);
    assert!(!held, "{said}");
    assert!(
        said.starts_with(
            "atomos-ask-password-serial.path is inactive, its condition met: no, though "
        ) && said.ends_with(" is there: nothing asks for a passphrase on the serial line\n"),
        "{said}"
    );
    let (held, said) = asked_on_the_line_decided("inactive", ("yes", EVALUATED), true);
    assert!(!held, "{said}");
    let (held, said) = asked_on_the_line_decided("failed", ("yes", EVALUATED), false);
    assert_eq!(
        (held, said.as_str()),
        (
            false,
            "atomos-ask-password-serial.path is failed, its condition met: yes, evaluated: \
             Mon 2026-12-28 10:08:01 CET\n"
        )
    );
}

/// Verifies: REQ-VAULT-87. Technique: decision-table, the agent's path
/// unit never tried, no first serial line. Oracle: systemd.unit(5) --
/// `ConditionResult=` says `no` of a unit whose condition was never
/// evaluated, and `ConditionTimestamp=` is empty then: no skip by the
/// condition, so nothing that would ask is there.
#[test]
fn the_serial_line_s_agent_never_tried_fails_the_claim() {
    assert_eq!(
        asked_on_the_line_decided("inactive", ("no", ""), false),
        (
            false,
            "atomos-ask-password-serial.path is inactive, its condition met: no, evaluated: \
             never\n"
                .to_owned()
        )
    );
}

/// Requirement: decision 0152 §7 with decision 0078 -- a vault that does
/// not open starts the updater's fallback on a machine an administrator
/// signs versions for, whose updater keeps one, and is claimed to there.
/// Technique: equivalence partitioning over the ways a vault opens at
/// boot, the machine signed for. Oracle: the keyring module's unit, which
/// says `OnFailure=` on that machine alone (`systemd::Failed`).
#[test]
fn a_vault_on_a_machine_whose_versions_are_signed_is_claimed_to_fall_back() {
    for unlock in ["tpm", "passphrase"] {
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
                "vault:not_opened_stops_itself/tpm",
                "vault:network_never_waits/tpm",
                "vault:known_to_networkmanager",
                "vault:sealed/tpm",
                "vault:seal_shut/tpm",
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
        assert_eq!(sealed.origin.field(), "vault.unlock");
        assert_eq!(sealed.level, Level::Three, "what the running machine keeps");
        let Check::CommandSucceeds { argv } = &sealed.check else {
            panic!("{:?}", sealed.check);
        };
        assert_eq!(*argv, ["test", "-s", atomos_config::schema::vault::SEALED]);
    }
    // The seal asked again once the moment is over, as root asks it: the
    // keyring's own word, which succeeds only where the TPM refused it.
    let shut = derive(&vaulted("installation", "tpm"))
        .into_iter()
        .find(|expectation| expectation.id == "vault:seal_shut/tpm")
        .expect("claimed");
    assert_eq!(shut.level, Level::Three);
    assert_eq!(shut.origin.field(), "vault.unlock");
    assert!(
        matches!(
            shut.breaker,
            Breaker::Unbreakable(atomos_config::expectations::Why::Elsewhere, _)
        ),
        "{:?}",
        shut.breaker
    );
    let Check::CommandSucceeds { argv } = &shut.check else {
        panic!("{:?}", shut.check);
    };
    assert_eq!(argv, &["/usr/lib/atomos/atomos-keyring", "shut"]);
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
    let derived = derive(&vaulted("vm", "passphrase"));
    let claim = derived
        .iter()
        .find(|expectation| expectation.id == "networks:secret_from_vault/wan")
        .expect("the PPPoE password's claim");
    assert_eq!(claim.level, Level::Three, "what the running keyring did");
    assert_eq!(claim.origin.field(), "networks.pppoe.password");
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
        "[keyring-network-secret-given] wan, pppoe.password: "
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
        "[keyring-network-secret-given] office, 802-11-wireless-security.psk: "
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

/// Requirement: decision 0152 §7 as amended 2026-12-26 (Q-499, roadmap
/// M7.34) -- a vault that does not open never takes the machine down: the
/// keyring's unit asks systemd for nothing as it fails, nothing of the
/// network's waits for it, and the vault's gate starts the fallback on a
/// version on trial, by the target a failed check reaches. Technique:
/// specification-based, each claim's check and its breaker. Oracle:
/// systemd.unit(5) -- `none` is `FailureAction=`'s default -- and the
/// breakers, decision 0031's halt and order.
#[test]
fn a_vault_not_opened_stops_nothing_below_it_and_falls_back_on_trial() {
    // Each claim one property of the keyring's unit, and each one's breaker
    // that property as decision 0031 had it: the claim decided with
    // systemd's answer stood in for, healthy and as its own breaker leaves
    // it, and the others' breakers leaving it whole.
    use atomos_test_world::answer::Outcome;
    let failed = atomos_config::schema::update::CHECK_FAILED;
    let healthy = [
        ("FailureAction", "none"),
        ("OnFailure", failed),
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
            "sed -i '/^OnFailure=/d' /etc/systemd/system/atomos-vault-opened.service",
            ("OnFailure", ""),
            format!(
                "atomos-vault-opened.service does not reach {failed} where it fails: a \
                 version on trial whose vault does not open is kept\n"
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
    let derived = derive(&vaulted_and_signed("vm", "tpm"));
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
            .find(|expectation| expectation.id == format!("vault:{id}/tpm"))
            .unwrap_or_else(|| panic!("{id} claimed"));
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{:?}", claim.check);
        };
        assert_eq!(argv[..2], ["sh", "-c"]);
        let Breaker::Commands {
            breaks, outcome, ..
        } = &claim.breaker
        else {
            panic!("{id}: {:?}", claim.breaker);
        };
        assert_eq!(*outcome, Outcome::Otherwise);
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
        units(vaulted("vm", "tpm")),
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
              unlock: tpm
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
    let derived = derive(&vaulted("vm", "tpm"));
    let claim = derived
        .iter()
        .find(|expectation| expectation.id == "vault:serves_without/nftables.service")
        .expect("claimed");
    assert_eq!(claim.level, Level::Two);
    let Check::CommandOutputExcludes { argv, needle } = &claim.check else {
        panic!("{:?}", claim.check);
    };
    assert_eq!(
        *argv,
        [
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

/// Requirement: decision 0338 item 2 with Q-499 and decision 0152 -- on an
/// image of the preview the atomos Network Manager owns the links and
/// NetworkManager is not in it, so the network's half of the vault's claims
/// names the atomos Network Manager's unit: it serves without the vault, and
/// the keyring is ordered before it never. Technique: equivalence
/// partitioning over the two subsystems. Oracle: decision 0338 (the one
/// subsystem an image carries) and the claims' own checks and breakers.
#[test]
fn on_the_preview_the_vault_s_network_claims_name_the_atomos_network_manager() {
    use atomos_config::machine::{NETWORK_MANAGER_UNIT, Subsystem};
    let mut previewed = vaulted("vm", "tpm");
    previewed.subsystem = Subsystem::AtomosNetworkManager;
    let derived = derive(&previewed);
    let serving: Vec<_> = derived
        .iter()
        .filter_map(|expectation| expectation.id.strip_prefix("vault:serves_without/"))
        .collect();
    assert_eq!(serving, [NETWORK_MANAGER_UNIT, "nftables.service"]);
    let waits = derived
        .iter()
        .find(|expectation| expectation.id == "vault:network_never_waits/tpm")
        .expect("claimed");
    let Check::CommandSucceeds { argv } = &waits.check else {
        panic!("{:?}", waits.check);
    };
    assert!(
        argv[2].contains(
            "for unit in atomos-network-manager.service network-pre.target network.target \
             nss-lookup.target time-sync.target; do"
        ),
        "{}",
        argv[2]
    );
    let Breaker::Commands { breaks, .. } = &waits.breaker else {
        panic!("{:?}", waits.breaker);
    };
    assert!(
        breaks.contains("Before=atomos-network-manager.service\n"),
        "{breaks}"
    );
}

/// A virtual machine of two pools whose vault opens `unlock`, its device
/// vault on the first: every way opens a virtual machine's.
fn on_two_pools(unlock: &str) -> atomos_config::schema::Config {
    on(
        "networks:\n  - name: wan\n    internet: none\n",
        &format!(
            "target: vm\nnetworks:\n  - network: wan\n    pppoe:\n      username: u\n      password: \
             vault:isp\nvault:\n  unlock: {unlock}\npools:\n  - name: data\n    disks: 1\n    \
             capacity: 8GiB\n    holds: [state]\n  - name: bulk\n    disks: 1\n    capacity: 8GiB\n    \
             datasets:\n      - name: srv\n        path: /srv\n"
        ),
    )
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)))
}

/// Requirement: REQ-BOOT-124, REQ-VAULT-113 and roadmap M4.60 -- where the
/// machine keeps its device vault on a pool, the barrier before the pools
/// is claimed taken as written: `atomos-pools` measured into PCR 11, the
/// machine halted where it fails, every pool's creation and import ordered
/// after it, and, where the TPM opens the vault, the early unit that opens
/// its seal before it; the phase word left out of systemd's record turns the
/// claim red, each reason said. Technique: decision table over the record,
/// the manager's word on the barrier, and the way the vault opens. Oracle:
/// the claim's answer with `systemctl` stood in for, and systemd-pcrphase's
/// record lines as systemd writes them.
#[test]
fn the_barrier_before_the_pools_is_claimed_measured_and_ordered_and_red_without_its_word() {
    let claim = |unlock: &str| {
        derive(&on_two_pools(unlock))
            .into_iter()
            .find(|expectation| expectation.id == "vault:closed_before_the_pools")
    };
    for unlock in ["passphrase", "tpm"] {
        let found = claim(unlock).expect("claimed");
        assert_eq!(found.origin.field(), "pools");
        assert_eq!(found.level, Level::Three);
        let Breaker::Commands { breaks, .. } = &found.breaker else {
            panic!("{:?}", found.breaker);
        };
        assert!(
            breaks.contains("atomos-pcrphase-pools.service.d")
                && breaks.contains("FailureAction=none"),
            "{breaks}"
        );
    }
    // None without a pool: nothing is read before sysinit.
    assert!(
        derive(&vaulted("installation", "tpm"))
            .iter()
            .all(|expectation| expectation.id != "vault:closed_before_the_pools")
    );

    let temporary = tempfile::Builder::new()
        .prefix("atomos-vault-barrier-")
        .tempdir()
        .expect("a directory of the test's own");
    let pools = "atomos-pool-create-data.service atomos-pool-import-data.service \
                 atomos-pool-create-bulk.service atomos-pool-import-bulk.service";
    let phase = "\u{1e}{\"pcr\":11,\"content_type\":\"systemd\",\"content\":{\"eventType\":\"phase\",\"string\":\"atomos-pools\"}}\n";
    let sysinit = "\u{1e}{\"pcr\":11,\"content_type\":\"systemd\",\"content\":{\"eventType\":\"phase\",\"string\":\"sysinit\"}}\n";
    let noughts = format!("{}\n", "0".repeat(64));
    let tpm = check_of(
        &[claim("tpm").expect("claimed")],
        "vault:closed_before_the_pools",
    );
    let decided = |manager: (&str, &str, &str), record: &str| {
        super::ssh::decided_by_the_record_after(
            &tpm,
            temporary.path(),
            manager,
            (Some(record), Some(&noughts)),
        )
    };
    let early = "tpm2.target atomos-early-unlock.service";
    assert_eq!(
        decided(("halt", pools, early), &format!("{phase}{sysinit}")),
        (true, String::new())
    );
    // The phase word left out: systemd's own at sysinit is no barrier
    // before the pools.
    assert_eq!(
        decided(("halt", pools, early), sysinit),
        (
            false,
            "the moment that opens sealed secrets is not over: PCR 11 was not measured on past \
             the signed policy (atomos-pcrphase-pools.service: \
             failed-atomos-pcrphase-pools.service), so what is sealed to it still opens;"
                .to_owned()
        )
    );
    // A pool read before it, or the seal opened after it.
    assert_eq!(
        decided(
            (
                "halt",
                "atomos-pool-create-data.service atomos-pool-import-data.service",
                early
            ),
            phase
        ),
        (
            false,
            "the moment that opens sealed secrets is not over: atomos-pcrphase-pools.service is \
             not ordered before atomos-pool-create-bulk.service; atomos-pcrphase-pools.service \
             is not ordered before atomos-pool-import-bulk.service;"
                .to_owned()
        )
    );
    assert_eq!(
        decided(("halt", pools, "tpm2.target"), phase),
        (
            false,
            "the moment that opens sealed secrets is not over: atomos-pcrphase-pools.service is \
             not ordered after atomos-early-unlock.service;"
                .to_owned()
        )
    );
    // Where a person opens the vault, nothing of it is opened in the
    // moment: the barrier is after nothing of the keyring's.
    let typed = check_of(
        &[claim("passphrase").expect("claimed")],
        "vault:closed_before_the_pools",
    );
    assert_eq!(
        super::ssh::decided_by_the_record_after(
            &typed,
            temporary.path(),
            ("halt", pools, "tpm2.target"),
            (Some(phase), Some(&noughts)),
        ),
        (true, String::new())
    );
}
