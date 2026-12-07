// SPDX-License-Identifier: Apache-2.0

//! The module contract (Q-230, CONTRIBUTING "The module contract"): beside
//! its code, every module has its golden cases, its oracle, its claims each
//! with a breaker, its virtual-machine scenario, its fault injections and its
//! page. The golden cases are `golden.rs`'s to hold, the breakers
//! `atomos-config`'s `breakers.rs`'s; this holds the rest. Each module has a
//! row naming the claims it makes -- each one the derivation makes -- and
//! the tests that are its oracle, its scenario and its fault injections --
//! every one a test that is there -- or saying why it has none.
//! A part a module did not have yet used to be written as such; the last of
//! them, the drivers' scenario and fault and the faults of storage and the
//! journal, came with the radio fixture and the kept machine's power lost, and
//! a module added now comes with all of it.

use std::path::Path;

/// What a module has of one part of the contract.
#[derive(Debug)]
enum Part {
    /// The tests that are it, by their names.
    Tests(&'static [&'static str]),
    /// None, and why none is needed.
    Not(&'static str),
}

use Part::{Not, Tests};

/// What a module claims of the machine it is part of (M0.17): the claims'
/// ids, each the beginning of one the derivation makes, or none and why.
#[derive(Debug)]
enum Claimed {
    /// The beginnings of its claims' ids.
    Ids(&'static [&'static str]),
    /// None, and why none is needed.
    Not(&'static str),
}

/// One module's row: its id, the claims it makes, and its oracle -- the program that reads what
/// it writes, asked -- its virtual-machine scenario, and its fault
/// injections, a machine's world taken away and the recovery asked.
struct Row {
    id: &'static str,
    claims: Claimed,
    oracle: Part,
    scenario: Part,
    faults: Part,
}

/// Why a base module has neither an oracle nor fault injections of its own.
const BASE: &str = "a base module: what it writes, and what it does, are its callers'";

/// Why a module that runs nothing has no fault to be injected.
const RUNS_NOTHING: &str = "it runs nothing a running machine could lose";

/// Every acceptance test that boots a machine is a scenario; these do for
/// what every image has.
const EVERY_IMAGE: &[&str] = &["a_configuration_becomes_a_machine_that_starts"];

/// The breaking run stops what runs and asks it back, which is a service
/// taken away and its recovery asked.
const BROKEN: &[&str] = &[
    "every_claim_the_flagship_makes_fails_when_broken",
    "atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one",
];

const ROWS: &[Row] = &[
    Row {
        id: "system-file",
        claims: Claimed::Not(BASE),
        oracle: Not(BASE),
        scenario: Tests(EVERY_IMAGE),
        faults: Not(BASE),
    },
    Row {
        id: "account",
        claims: Claimed::Not(BASE),
        oracle: Not(BASE),
        scenario: Tests(EVERY_IMAGE),
        faults: Not(BASE),
    },
    Row {
        id: "apt",
        claims: Claimed::Not(BASE),
        oracle: Not(BASE),
        scenario: Tests(EVERY_IMAGE),
        faults: Not(BASE),
    },
    Row {
        id: "dnsmasq",
        claims: Claimed::Ids(&["dns:", "services:dhcp"]),
        oracle: Tests(&["dnsmasq_reads_every_file_this_build_writes_for_it"]),
        scenario: Tests(&["a_router_serves_its_network_to_a_machine_on_it"]),
        faults: Tests(&["a_router_serves_its_network_to_a_machine_on_it"]),
    },
    Row {
        id: "drivers",
        claims: Claimed::Ids(&["drivers:"]),
        oracle: Tests(&[
            "every_package_a_category_names_is_a_package_debian_has",
            "systemd_analyze_scores_every_hardened_daemon_under_its_ceiling",
        ]),
        scenario: Tests(&["a_machine_joins_its_wlan_through_an_access_point_the_test_stands_for"]),
        // Its access point off the air a minute, and the machine joined
        // again.
        faults: Tests(&["a_machine_joins_its_wlan_through_an_access_point_the_test_stands_for"]),
    },
    Row {
        id: "systemd-unit",
        claims: Claimed::Not(BASE),
        oracle: Tests(&[
            "systemd_reads_every_word_the_way_it_was_written",
            "systemd_reads_every_unit_shape_without_a_complaint",
            "systemd_verifies_every_mount_under_the_name_it_insists_on",
        ]),
        scenario: Tests(EVERY_IMAGE),
        faults: Not(BASE),
    },
    Row {
        id: "hostname",
        claims: Claimed::Ids(&["system:hostname", "system:fqdn"]),
        oracle: Not("one name on a line, which no program has a grammar for"),
        scenario: Tests(EVERY_IMAGE),
        faults: Not(RUNS_NOTHING),
    },
    Row {
        id: "identity",
        claims: Claimed::Ids(&["identity:", "target:", "boot:machine_id_kept"]),
        oracle: Tests(&["a_description_a_shell_would_read_differently_is_written_as_it_was_meant"]),
        scenario: Tests(EVERY_IMAGE),
        faults: Not(RUNS_NOTHING),
    },
    Row {
        id: "kernel",
        claims: Claimed::Ids(&["base:microcode"]),
        oracle: Not("it installs packages and writes nothing of its own"),
        scenario: Tests(EVERY_IMAGE),
        faults: Not(RUNS_NOTHING),
    },
    Row {
        id: "timezone",
        claims: Claimed::Ids(&["system:timezone"]),
        oracle: Tests(&["the_c_library_reads_the_zone_the_link_names"]),
        scenario: Tests(EVERY_IMAGE),
        faults: Not(RUNS_NOTHING),
    },
    Row {
        id: "keyboard",
        claims: Claimed::Ids(&["system:keyboard"]),
        oracle: Tests(&["the_console_compiles_the_keymap_the_file_names"]),
        scenario: Tests(EVERY_IMAGE),
        faults: Not(RUNS_NOTHING),
    },
    Row {
        id: "locale",
        claims: Claimed::Ids(&["system:locale"]),
        oracle: Tests(&["the_c_library_compiles_and_reads_the_locale_the_files_name"]),
        scenario: Tests(EVERY_IMAGE),
        faults: Not(RUNS_NOTHING),
    },
    Row {
        id: "hardening",
        claims: Claimed::Ids(&["hardening:"]),
        oracle: Tests(&[
            "modprobe_reads_the_blocklist_the_way_it_is_meant",
            "systemd_analyze_scores_every_hardened_daemon_under_its_ceiling",
        ]),
        scenario: Tests(EVERY_IMAGE),
        faults: Tests(BROKEN),
    },
    Row {
        id: "apps",
        claims: Claimed::Ids(&["apps:"]),
        oracle: Tests(&["systemd_reads_every_unit_shape_without_a_complaint"]),
        scenario: Tests(&[
            "atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one",
        ]),
        faults: Tests(BROKEN),
    },
    Row {
        id: "users",
        claims: Claimed::Ids(&["users:"]),
        oracle: Tests(&["shadow_s_own_checkers_find_nothing_wrong_with_the_accounts"]),
        scenario: Tests(&[
            "atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one",
        ]),
        faults: Not(RUNS_NOTHING),
    },
    Row {
        id: "packages",
        claims: Claimed::Ids(&["packages:"]),
        oracle: Not(
            "the packages a configuration names, which apt finds or refuses as the image is built",
        ),
        scenario: Tests(EVERY_IMAGE),
        faults: Not(RUNS_NOTHING),
    },
    Row {
        id: "manuals",
        claims: Claimed::Ids(&["manuals:"]),
        oracle: Not("it writes nothing of its own"),
        scenario: Tests(EVERY_IMAGE),
        faults: Tests(BROKEN),
    },
    Row {
        id: "bus",
        claims: Claimed::Ids(&["bus:"]),
        oracle: Not("it installs Debian's daemon and writes nothing of its own"),
        scenario: Tests(EVERY_IMAGE),
        faults: Tests(BROKEN),
    },
    Row {
        id: "nss",
        claims: Claimed::Ids(&["nss:"]),
        oracle: Not("it installs Debian's package and writes nothing of its own"),
        scenario: Tests(EVERY_IMAGE),
        faults: Tests(BROKEN),
    },
    Row {
        id: "trust",
        claims: Claimed::Ids(&["trust:"]),
        oracle: Tests(&[
            "update_ca_certificates_puts_the_root_the_module_writes_in_the_bundle_its_claim_asks",
        ]),
        scenario: Tests(EVERY_IMAGE),
        faults: Not("it runs nothing a running machine could lose: a bundle of files"),
    },
    Row {
        id: "memory",
        claims: Claimed::Ids(&["memory:"]),
        oracle: Tests(&["systemd_reads_a_slice_s_bounds_as_a_share_of_this_machine_s_memory"]),
        scenario: Tests(&["a_login_that_fills_memory_takes_itself_down_and_nothing_else"]),
        faults: Tests(&["a_login_that_fills_memory_takes_itself_down_and_nothing_else"]),
    },
    Row {
        id: "networkmanager",
        claims: Claimed::Ids(&["networks:backend"]),
        oracle: Tests(&["networkmanager_reads_the_settings_this_build_writes_for_it"]),
        scenario: Tests(&["a_router_serves_its_network_to_a_machine_on_it"]),
        faults: Tests(&["a_router_serves_its_network_to_a_machine_on_it"]),
    },
    Row {
        id: "networks",
        claims: Claimed::Ids(&["networks:"]),
        oracle: Tests(&[
            "dnsmasq_reads_every_file_this_build_writes_for_it",
            "nmcli_reads_every_profile_as_written",
        ]),
        scenario: Tests(&[
            "a_router_serves_its_network_to_a_machine_on_it",
            "atomos_test_stands_a_provider_in_front_of_a_network_the_image_dials",
        ]),
        faults: Tests(&[
            "a_router_serves_its_network_to_a_machine_on_it",
            "a_machine_dials_again_when_its_provider_hangs_up_or_its_line_dies",
        ]),
    },
    Row {
        id: "firewall",
        claims: Claimed::Ids(&["firewall:", "traffic:"]),
        oracle: Tests(&[
            "nftables_accepts_every_ruleset_this_module_writes",
            "every_claim_about_the_ruleset_is_answered_by_nftables_itself",
        ]),
        scenario: Tests(&["a_prober_asks_a_gateway_what_only_its_networks_can_answer"]),
        faults: Tests(&["a_router_serves_its_network_to_a_machine_on_it"]),
    },
    Row {
        id: "ssh",
        claims: Claimed::Ids(&["ssh:"]),
        oracle: Tests(&["sshd_reads_the_file_this_build_writes_for_it"]),
        scenario: Tests(&["a_machine_keeps_the_host_key_its_first_boot_made"]),
        faults: Tests(&["a_machine_keeps_the_host_key_its_first_boot_made"]),
    },
    Row {
        id: "wireguard",
        claims: Claimed::Ids(&["wireguard:"]),
        oracle: Tests(&["nmcli_reads_every_profile_as_written"]),
        scenario: Tests(&["a_prober_asks_a_gateway_what_only_its_networks_can_answer"]),
        // The vaulted machine's breaking run: each tunnel's key, its port and
        // its peers taken away, and a device joined again afterwards.
        faults: Tests(&["a_virtual_machine_opens_its_vault_from_its_hypervisor"]),
    },
    Row {
        id: "time",
        claims: Claimed::Ids(&["time:"]),
        oracle: Tests(&[
            "chronyd_reads_the_file_this_build_writes_for_it",
            "chrony_keeps_time_only_from_a_server_that_proves_who_it_is",
        ]),
        scenario: Tests(&[
            "atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one",
        ]),
        // Every source taken offline and the clock asked to follow one again,
        // by the breaking run; and the oracle's world whose certificate the
        // machine does not trust.
        faults: Tests(BROKEN),
    },
    Row {
        id: "files",
        claims: Claimed::Ids(&["files:", "links:"]),
        oracle: Not("it copies what the configuration names, as it is"),
        scenario: Tests(&["every_claim_the_flagship_makes_fails_when_broken"]),
        faults: Not(RUNS_NOTHING),
    },
    Row {
        id: "kiosk",
        claims: Claimed::Ids(&["kiosk:"]),
        oracle: Tests(&["the_browser_s_policy_is_json_and_takes_away_what_a_kiosk_has_no_use_for"]),
        scenario: Tests(&[
            "a_kiosk_boots_over_the_network_into_the_page_it_shows",
            "a_virtual_machine_boots_from_the_disk_it_was_built_as",
        ]),
        faults: Tests(&["a_virtual_machine_boots_from_the_disk_it_was_built_as"]),
    },
    Row {
        id: "storage",
        claims: Claimed::Ids(&["storage:", "mounts:"]),
        oracle: Tests(&["systemd_verifies_every_mount_under_the_name_it_insists_on"]),
        scenario: Tests(&["a_virtual_machine_boots_from_the_disk_it_was_built_as"]),
        // Its power lost with the pool mounted -- the reset button -- and
        // every claim of the pool's asked again.
        faults: Tests(&["atomos_test_opens_a_copy_of_the_vault_and_never_the_operator_s"]),
    },
    Row {
        id: "backup",
        claims: Claimed::Ids(&["backup:"]),
        // What it writes is read by the programs that use it, in the
        // scenario: the settings and the program by the shell that runs it,
        // the host key by ssh against a real SFTP server, the repository by
        // restic.
        oracle: Not(
            "read by sh, ssh and restic themselves in the scenario, against a real SFTP server",
        ),
        scenario: Tests(&["a_virtual_machine_backs_its_pool_up_to_an_sftp_target"]),
        faults: Not(
            "a target that does not answer and a backup stopped half way are the backup's \
             step 7, played through with a restore in atomos test",
        ),
    },
    Row {
        id: "health",
        claims: Claimed::Ids(&["health:"]),
        // What smartd runs under, scored by systemd against Debian's unit;
        // the configuration is read by smartd itself on the machine, which
        // says each disk it took from it.
        oracle: Tests(&["systemd_analyze_scores_every_hardened_daemon_under_its_ceiling"]),
        scenario: Tests(&["a_virtual_machine_boots_from_the_disk_it_was_built_as"]),
        // smartd stopped in the breaking run of a machine with a SATA and an
        // NVMe disk, and asked again whether it watches them.
        faults: Tests(&["a_virtual_machine_boots_from_the_disk_it_was_built_as"]),
    },
    Row {
        id: "journal",
        claims: Claimed::Ids(&["journal:"]),
        oracle: Tests(&["journald_reads_the_drop_ins_this_build_writes_without_a_word_about_them"]),
        scenario: Tests(EVERY_IMAGE),
        // Its power lost while it writes to the pool it is kept on, and
        // asked again whether it is kept there and read whole.
        faults: Tests(&["atomos_test_opens_a_copy_of_the_vault_and_never_the_operator_s"]),
    },
    Row {
        id: "dyndns",
        claims: Claimed::Ids(&["dyndns:"]),
        oracle: Tests(&["what_the_build_writes_is_what_the_program_reads_and_says"]),
        scenario: Tests(&["a_virtual_machine_opens_its_vault_from_its_hypervisor"]),
        // Its breaking run: another address kept at the provider, and the
        // record kept again once the program starts anew.
        faults: Tests(&["a_virtual_machine_opens_its_vault_from_its_hypervisor"]),
    },
    Row {
        id: "caddy",
        claims: Claimed::Ids(&["sites:"]),
        oracle: Tests(&[
            "caddy_serves_every_site_as_its_claims_say_and_each_breaker_breaks_its_claim",
            "systemd_analyze_scores_every_hardened_daemon_under_its_ceiling",
        ]),
        scenario: Tests(&[
            "a_virtual_machine_opens_its_vault_from_its_hypervisor",
            "a_prober_asks_a_gateway_what_only_its_networks_can_answer",
        ]),
        // The service behind a site stopped and the answer asked, Caddy
        // restarted on a file that offers what it must not: in the oracle,
        // and by the breaking run of the vaulted machine.
        faults: Tests(&[
            "caddy_serves_every_site_as_its_claims_say_and_each_breaker_breaks_its_claim",
            "a_virtual_machine_opens_its_vault_from_its_hypervisor",
        ]),
    },
    Row {
        id: "postgres",
        claims: Claimed::Ids(&["postgres:"]),
        oracle: Tests(&[
            "postgresql_reads_what_the_build_writes_and_declares_each_database",
            "each_app_works_in_its_database_as_it_is_given",
            "systemd_analyze_scores_the_server_under_its_ceiling",
        ]),
        scenario: Tests(&["atomos_test_opens_a_copy_of_the_vault_and_never_the_operator_s"]),
        // The server stopped and a database renamed, and each asked back, by
        // the breaking run of the machine that keeps its databases.
        faults: Tests(&["atomos_test_opens_a_copy_of_the_vault_and_never_the_operator_s"]),
    },
    Row {
        id: "containers",
        claims: Claimed::Ids(&["containers:", "pods:"]),
        oracle: Tests(&["quadlet_makes_units_systemd_scores_under_their_ceiling"]),
        scenario: Tests(&["a_machine_runs_its_containers_from_the_images_its_build_baked"]),
        // Each container, its pod and its site stopped, the address of its
        // network taken away, an image put in Podman's own store: each asked
        // back, by the breaking run of the machine with containers.
        faults: Tests(&["a_machine_runs_its_containers_from_the_images_its_build_baked"]),
    },
    Row {
        id: "keyring",
        claims: Claimed::Ids(&["vault:"]),
        oracle: Tests(&[
            "debian_says_the_keyring_s_libraries_come_with_the_packages_its_module_installs",
        ]),
        scenario: Tests(&["a_virtual_machine_opens_its_vault_from_its_hypervisor"]),
        faults: Tests(&[
            "a_virtual_machine_opens_its_vault_from_its_hypervisor",
            "a_machine_asks_for_its_vault_s_passphrase_until_it_is_the_one",
        ]),
    },
];

/// Every test's source, where a row's tests are looked for: the modules',
/// the settings', the acceptance tests'.
fn sources() -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = String::new();
    for directory in [
        "crates/atomos-modules/tests",
        "crates/atomos-modules/tests/base",
        "crates/atomos-settings/tests",
        "crates/atomos-cli/tests",
    ] {
        for entry in std::fs::read_dir(root.join(directory))
            .expect("a directory of tests")
            .flatten()
        {
            if entry.path().extension().is_some_and(|kind| kind == "rs") {
                found.push_str(&std::fs::read_to_string(entry.path()).expect("readable"));
            }
        }
    }
    found
}

#[test]
fn every_module_has_its_row_and_every_test_a_row_names_is_there() {
    let registry = atomos_modules::registry().expect("the registry");
    let modules: Vec<&str> = registry
        .ordered()
        .expect("ordered")
        .iter()
        .map(|module| module.id())
        .collect();
    let rows: Vec<&str> = ROWS.iter().map(|row| row.id).collect();
    for module in &modules {
        assert!(
            rows.contains(module),
            "module {module:?} has no row in the contract"
        );
    }
    for row in &rows {
        assert!(modules.contains(row), "{row:?} is no module any more");
    }
    let sources = sources();
    let mut missing = Vec::new();
    for row in ROWS {
        for (part, what) in [
            ("oracle", &row.oracle),
            ("scenario", &row.scenario),
            ("faults", &row.faults),
        ] {
            match what {
                Tests(names) => {
                    assert_ne!(names.len(), 0, "{} names no {part} test", row.id);
                    for name in *names {
                        if !sources.contains(&format!("fn {name}(")) {
                            missing.push(format!("{}'s {part}: {name}", row.id));
                        }
                    }
                }
                Not(why) => assert_ne!(*why, "", "{}'s {part}: why none", row.id),
            }
        }
    }
    assert!(
        missing.is_empty(),
        "tests the contract names that are not there:\n{}",
        missing.join("\n")
    );
}

/// The derivation's source, where every claim's id is written: the
/// expectations of `atomos-config`.
fn derivation() -> String {
    let at = Path::new(env!("CARGO_MANIFEST_DIR")).join("../atomos-config/src/expectations");
    let mut found = String::new();
    for entry in std::fs::read_dir(at).expect("the expectations").flatten() {
        if entry.path().extension().is_some_and(|kind| kind == "rs") {
            found.push_str(&std::fs::read_to_string(entry.path()).expect("readable"));
        }
    }
    found
}

#[test]
fn every_module_names_the_claims_it_makes_and_each_is_made() {
    // A module that changes the machine says what of it is asked on the
    // running machine (M0.17): one beginning of a claim's id at least, each
    // one the derivation writes -- or why it asks nothing of its own.
    let derivation = derivation();
    let mut unmade = Vec::new();
    for row in ROWS {
        match row.claims {
            Claimed::Ids(beginnings) => {
                assert_ne!(beginnings.len(), 0, "{} names no claim", row.id);
                for beginning in beginnings {
                    assert!(
                        beginning.contains(':'),
                        "{}: {beginning} is no claim's id",
                        row.id
                    );
                    if !derivation.contains(&format!("\"{beginning}")) {
                        unmade.push(format!("{}: {beginning}", row.id));
                    }
                }
            }
            Claimed::Not(why) => assert_ne!(why, "", "{}: why no claim", row.id),
        }
    }
    assert!(
        unmade.is_empty(),
        "claims the contract names that no derivation makes:\n{}",
        unmade.join("\n")
    );
}

/// Claims no module makes, and whose they are.
const NO_MODULE_S: &[(&str, &str)] = &[
    (
        "output:",
        "the build's own: what it wrote, asked of the image it is",
    ),
    ("tests:", "the operator's own tests, written under `tests:`"),
    (
        "system:root",
        "the base image's own: Debian's root account, with no password, which no module sets",
    ),
];

#[test]
fn every_claim_the_derivation_makes_is_a_module_s_or_said_whose() {
    // The other way round: a claim no module names is one nobody answers
    // for when it changes (M0.17). Every id the derivation writes -- up to
    // the first part it fills in -- begins as a module names it, or is one
    // of the few that are nobody's module's.
    let derivation = derivation_outside_tests();
    let named: Vec<&str> = ROWS
        .iter()
        .filter_map(|row| match row.claims {
            Claimed::Ids(beginnings) => Some(beginnings),
            Claimed::Not(_) => None,
        })
        .flatten()
        .copied()
        .chain(NO_MODULE_S.iter().map(|(beginning, _)| *beginning))
        .collect();
    let mut unowned = Vec::new();
    for at in ["id: \"", "id: format!(\""] {
        for (index, _) in derivation.match_indices(at) {
            let written = &derivation[index + at.len()..];
            let end = written.find(['"', '{']).unwrap_or(written.len());
            let id = &written[..end];
            let filled = written[end..].starts_with('{');
            let owned = named.iter().any(|beginning| {
                id.starts_with(beginning) || (filled && beginning.starts_with(id))
            });
            if !owned && !id.is_empty() {
                unowned.push(id.to_owned());
            }
        }
    }
    unowned.sort();
    unowned.dedup();
    assert!(
        unowned.is_empty(),
        "claims no module names, nor NO_MODULE_S:\n{}",
        unowned.join("\n")
    );
}

/// The derivation's source without its tests, whose ids are made up.
fn derivation_outside_tests() -> String {
    derivation()
        .split("#[cfg(test)]")
        .enumerate()
        .map(|(index, part)| {
            if index == 0 {
                part
            } else {
                part.split_once("\n}\n").map_or("", |(_, after)| after)
            }
        })
        .collect()
}
