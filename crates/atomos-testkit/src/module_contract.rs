// SPDX-License-Identifier: Apache-2.0

//! The module contract's tests that are other crates' than
//! `atomos-modules`' (CONTRIBUTING.md, "The module contract"; Q-230). A row
//! of the contract, in `atomos-modules`' `tests/contract.rs`, names the
//! tests that are a module's oracle, its scenario and its fault injections,
//! and some of them are tests of `atomos-cli` -- the scenarios, which boot
//! an image -- and of `atomos-settings`. No crate reads another's tests
//! (CONTRIBUTING.md 5d rule 7), so the contract is held in two halves that
//! meet here, the harness every one of them is tested with: the contract's
//! test holds each name of a row to its own crate's sources or to
//! [`ELSEWHERE`], and every name here to a row that names it; each crate
//! here holds the names it is given to its own tests with [`absent`].

use std::path::{Path, PathBuf};

use atomos_error::said;

/// Each crate but `atomos-modules` whose tests a row of the module
/// contract names, with the names of those tests, in order.
pub const ELSEWHERE: &[(&str, &[&str])] = &[
    (
        "atomos-cli",
        &[
            "a_check_stopped_while_its_snapshot_is_mounted_leaves_no_key_that_stops_the_next",
            "a_client_without_an_administrator_s_certificate_is_refused_before_any_byte_is_read",
            "a_cluster_of_three_servers_is_healthy_and_keeps_its_quorum_when_one_is_gone",
            "a_configuration_becomes_a_machine_that_starts",
            "a_dataset_its_pool_lost_is_said_and_held_and_never_made_again_empty",
            "a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws",
            "a_desktop_machine_keeps_its_person_s_session_when_logins_fill_its_memory",
            "a_desktop_machine_keeps_the_firmware_s_logo_until_its_session_fades_in_through_it",
            "a_desktop_s_person_prints_to_the_printer_the_directory_names_and_not_to_an_impostor",
            "a_desktop_session_plays_and_records_sound_through_its_card",
            "a_desktop_session_s_power_service_answers_on_systemd_s_socket_and_is_started_by_it",
            "a_gateway_whose_ruleset_does_not_load_brings_no_card_up_and_answers_nothing",
            "a_hub_pulls_its_machine_raw_and_the_machine_restores_from_it_read_whole",
            "a_kiosk_s_power_service_answers_on_systemd_s_socket_and_says_the_machine_s_defaults",
            "a_kiosk_starts_from_its_disk_into_the_page_it_shows",
            "a_login_that_fills_memory_takes_itself_down_and_nothing_else",
            "a_machine_a_generation_behind_is_pushed_each_barrier_and_each_marked_good_first",
            "a_machine_asks_for_its_vault_s_passphrase_until_it_is_the_one",
            "a_machine_dials_again_when_its_provider_hangs_up_or_its_line_dies",
            "a_machine_joins_its_wlan_through_an_access_point_the_test_stands_for",
            "a_machine_keeps_the_host_key_its_first_boot_made",
            "a_machine_sends_its_security_receiver_a_logon_classed_by_ocsf_and_nothing_else",
            "a_machine_ships_its_journal_and_metrics_and_loses_no_line_while_its_receiver_is_away",
            "a_machine_whose_power_is_cut_imports_its_own_pool_at_the_next_start_without_force",
            "a_machine_whose_vault_keeps_no_key_keeps_it_sealed_to_its_tpm_across_reboots",
            "a_machine_with_a_pool_answers_the_backup_s_calls_as_openzfs_was_recorded",
            "a_machine_with_a_pool_loads_the_openzfs_its_build_signed",
            "a_member_s_pods_are_told_of_its_own_resolver_alone_which_asks_nothing_in_the_clear",
            "a_mirror_started_without_a_member_is_imported_degraded_and_heals_once_it_is_back",
            "a_person_without_a_shell_moves_files_by_sftp_and_an_rsa_key_is_refused",
            "a_pool_another_host_left_imported_is_refused_and_nothing_of_it_mounted",
            "a_pool_made_anew_is_restored_by_its_signature_and_an_order_the_hub_cannot_carry_restarts_nothing",
            "a_pool_whose_guid_cannot_be_kept_is_let_go_and_the_next_start_keeps_it",
            "a_prober_asks_a_gateway_what_only_its_networks_can_answer",
            "a_publication_cut_off_while_it_pushes_and_run_again_goes_on_where_the_machine_is",
            "a_publication_for_another_machine_is_refused_by_its_key_and_by_the_machine_s_receiver",
            "a_published_restore_order_puts_the_backup_in_place_across_two_starts_and_its_confirmation_destroys_what_was_kept_aside",
            "a_push_whose_line_is_cut_in_its_system_is_taken_up_and_the_rest_alone_carried",
            "a_raidz_is_refused_short_of_a_disk_imported_without_two_refused_without_all_and_heals",
            "a_rest_changed_under_the_same_name_is_refused_never_stitched_and_written_whole_after",
            "a_restore_stopped_right_after_its_record_is_left_alone_at_the_next_start_and_one_stopped_right_before_it_is_recorded_then",
            "a_router_keeps_its_collection_s_version_before_where_a_fetch_fails",
            "a_router_keeps_its_firewall_s_set_where_a_fetch_fails",
            "a_router_keeps_the_version_before_where_its_threat_feed_fails",
            "a_router_refuses_a_version_that_would_empty_a_large_zone",
            "a_router_refuses_what_its_threat_feed_lists",
            "a_router_serves_its_network_to_a_machine_on_it",
            "a_service_keeps_what_it_wrote_on_its_dataset_through_an_update",
            "a_service_opens_the_devices_its_words_grant_and_writes_its_own_places_alone",
            "a_shutdown_while_the_pool_is_created_waits_for_it_and_the_next_start_imports_it",
            "a_unit_admitted_to_nothing_is_refused_and_the_admitted_ones_answered",
            "a_version_on_trial_whose_ruleset_does_not_load_falls_back_at_the_check_s_first_failure",
            "a_version_on_trial_whose_tpm_device_comes_late_waits_for_it_and_is_marked_good",
            "a_version_pushed_into_the_other_slot_starts_and_is_marked_good",
            "a_version_pushed_that_never_starts_falls_back_to_the_version_before_said",
            "a_virtual_machine_boots_from_the_disk_the_installer_wrote",
            "a_virtual_machine_opens_its_vault_from_its_hypervisor",
            "an_encrypted_pool_opens_its_early_datasets_before_its_vault_and_the_rest_after",
            "an_organisation_s_authority_opens_its_domain_s_sites_and_no_other_in_browser_and_curl",
            "atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one",
            "atomos_test_opens_a_copy_of_the_vault_and_never_the_operator_s",
            "atomos_test_stands_a_provider_in_front_of_a_network_the_image_dials",
            "the_anchor_key_is_refused_once_the_moment_has_ended",
            "the_anchor_key_signs_the_boot_s_start_in_the_moment",
            "the_flagship_bound_by_atomos_test_holds_every_claim",
        ],
    ),
    (
        "atomos-lease-names",
        &["the_names_of_leases_written_by_anybody_are_held_to_what_a_lease_may_be_named"],
    ),
    ("atomos-settings", &["nmcli_reads_every_profile_as_written"]),
    (
        "atomos-pki",
        &["openssl_reads_each_cluster_authority_as_a_root_for_certificates_alone"],
    ),
];

/// That every test [`ELSEWHERE`] gives the crate `holder`, whose manifest's
/// directory is `manifest`, is defined below its `tests` directory: the one
/// body of each holder's own check, `env!("CARGO_PKG_NAME")` and
/// `env!("CARGO_MANIFEST_DIR")` given.
///
/// # Panics
///
/// Where one is not there, naming each, and as [`absent`] panics.
#[track_caller]
pub fn all_here(holder: &str, manifest: &str) {
    let absent = absent(holder, &Path::new(manifest).join("tests"));
    assert!(
        absent.is_empty(),
        "tests the module contract names that this crate's tests do not define -- name a \
         renamed one anew in atomos-testkit's module_contract::ELSEWHERE and in atomos-modules' \
         tests/contract.rs: {absent:?}"
    );
}

/// The tests [`ELSEWHERE`] gives the crate `holder` that no Rust file below
/// `tests` -- the crate's tests' directory, at any depth -- defines, as
/// `fn <name>(`: none where every one is there.
///
/// # Panics
///
/// Where [`ELSEWHERE`] gives `holder` no test -- a check that holds nothing
/// is no pass -- and where `tests` is not there, holds no Rust file or a
/// file of it cannot be read.
#[must_use]
pub fn absent(holder: &str, tests: &Path) -> Vec<&'static str> {
    let given = ELSEWHERE
        .iter()
        .find_map(|(crate_name, names)| (*crate_name == holder).then_some(*names))
        .unwrap_or_else(|| {
            panic!(
                "the module contract names no test of {holder}: take its check away, or name its \
                 tests in atomos-testkit's module_contract::ELSEWHERE"
            )
        });
    absent_from(given, tests)
}

/// Those of `names` that no Rust file below `tests` defines.
fn absent_from(names: &[&'static str], tests: &Path) -> Vec<&'static str> {
    let mut sources = String::new();
    let mut read = 0_usize;
    let mut directories: Vec<PathBuf> = vec![tests.to_path_buf()];
    while let Some(at) = directories.pop() {
        let entries = std::fs::read_dir(&at)
            .unwrap_or_else(|error| panic!("{} is not there: {}", at.display(), said(&error)));
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                directories.push(path);
            } else if path.extension().is_some_and(|kind| kind == "rs") {
                let text = std::fs::read_to_string(&path)
                    .unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)));
                sources.push_str(&text);
                read += 1;
            }
        }
    }
    assert_ne!(read, 0, "{} holds no Rust file", tests.display());
    names
        .iter()
        .copied()
        .filter(|name| !sources.contains(&format!("fn {name}(")))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{ELSEWHERE, absent, absent_from};

    /// A directory of the test's own.
    fn scratch() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-module-contract-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// Verifies: REQ-CI-50. Technique: partition. Oracle: specification.
    ///
    /// The specification: a test is there where a Rust file of the crate's
    /// tests defines it. A test defined in a file at the top or below it is
    /// there; one only called, only mentioned, or defined in a file that is
    /// no Rust is not.
    #[test]
    fn a_test_is_there_where_a_rust_file_of_the_tests_defines_it() {
        let directory = scratch();
        let tests = directory.path();
        std::fs::create_dir_all(tests.join("qemu")).expect("a directory");
        std::fs::write(tests.join("top.rs"), "#[test]\nfn at_the_top() {}\n").expect("written");
        std::fs::write(
            tests.join("qemu/deeper.rs"),
            "fn below_it() {}\nfn calls() { only_called(); }\n// fn only_mentioned\n",
        )
        .expect("written");
        std::fs::write(tests.join("qemu/notes.txt"), "fn in_no_rust() {}\n").expect("written");
        assert_eq!(
            absent_from(
                &[
                    "at_the_top",
                    "below_it",
                    "only_called",
                    "only_mentioned",
                    "in_no_rust"
                ],
                tests
            ),
            ["only_called", "only_mentioned", "in_no_rust"]
        );
        assert_eq!(absent_from(&["at_the_top"], tests), Vec::<&str>::new());
    }

    /// Verifies: REQ-CI-50. Technique: partition. Oracle: specification.
    ///
    /// The specification: a check that reads nothing is no pass.
    #[test]
    #[should_panic(expected = "holds no Rust file")]
    fn tests_without_rust_are_no_pass() {
        let directory = scratch();
        std::fs::write(directory.path().join("notes.txt"), "fn t() {}\n").expect("written");
        let _ = absent_from(&["t"], directory.path());
    }

    /// Verifies: REQ-CI-50. Technique: fault-injection. Oracle: specification.
    ///
    /// The specification: a Rust file of the tests that cannot be read is no
    /// pass either -- a link to nothing, named as a Rust file, fails the
    /// check, naming it.
    #[test]
    #[should_panic(expected = "broken.rs")]
    fn a_rust_file_that_cannot_be_read_is_no_pass() {
        let directory = scratch();
        std::os::unix::fs::symlink(
            directory.path().join("nothing"),
            directory.path().join("broken.rs"),
        )
        .expect("linked");
        let _ = absent_from(&["t"], directory.path());
    }

    /// Verifies: REQ-CI-50. Technique: partition. Oracle: specification.
    ///
    /// The specification: a check that reads nothing is no pass.
    #[test]
    #[should_panic(expected = "is not there")]
    fn tests_not_there_are_no_pass() {
        let directory = scratch();
        let _ = absent_from(&["t"], &directory.path().join("gone"));
    }

    /// Verifies: REQ-CI-50. Technique: partition. Oracle: specification.
    ///
    /// The specification: a crate's check holds the names the list gives
    /// it, and nothing where it gives none.
    #[test]
    #[should_panic(expected = "the module contract names no test of atomos-modules")]
    fn a_crate_the_list_gives_no_test_is_no_pass() {
        let directory = scratch();
        let _ = absent("atomos-modules", directory.path());
    }

    /// Verifies: REQ-CI-50. Technique: partition. Oracle: specification.
    ///
    /// The specification: CONTRIBUTING.md, "The module contract". Each
    /// crate is listed once, never the modules' own, with a test at least;
    /// and no test twice, whose crate would be two.
    #[test]
    fn each_crate_is_listed_once_with_its_tests_and_no_test_twice() {
        let mut holders = BTreeSet::new();
        let mut names = BTreeSet::new();
        for (holder, tests) in ELSEWHERE {
            assert!(holders.insert(*holder), "{holder} listed twice");
            assert_ne!(*holder, "atomos-modules", "the contract's own crate");
            assert!(!tests.is_empty(), "{holder} with no test");
            assert!(tests.windows(2).all(|pair| pair[0] < pair[1]), "{holder}");
            for name in *tests {
                assert!(names.insert(*name), "{name} listed twice");
            }
        }
    }
}
