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

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use Part::{Not, Tests};

/// What a module has of one part of the contract.
#[derive(Debug)]
enum Part {
    /// The tests that are it, by their names.
    Tests(&'static [&'static str]),
    /// None, and why none is needed.
    Not(&'static str),
}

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
const EVERY_IMAGE: &[&str] = &[
    "a_configuration_becomes_a_machine_that_starts",
    "the_flagship_bound_by_atomos_test_holds_every_claim",
];

/// The breaking run stops what runs and asks it back, which is a service
/// taken away and its recovery asked.
const BROKEN: &[&str] = &[
    "the_flagship_bound_by_atomos_test_holds_every_claim",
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
        id: "signer",
        claims: Claimed::Not(BASE),
        oracle: Not(BASE),
        // No image carries the signer yet: the QEMU tests stand in for the
        // module that asks it, and boot it under its unit as it ships.
        scenario: Tests(&[
            "the_anchor_key_signs_the_boot_s_start_in_the_moment",
            "a_unit_admitted_to_nothing_is_refused_and_the_admitted_ones_answered",
            "the_attestation_key_quotes_pcr_7_and_11_as_the_boot_measured_them",
            "a_key_is_made_for_the_installation_alone_and_another_unit_s_asking_refused",
        ]),
        faults: Tests(&[
            "the_anchor_key_is_refused_once_the_moment_has_ended",
            "no_key_of_the_signer_s_can_leave_the_tpm_and_one_made_to_is_refused_at_load",
        ]),
    },
    Row {
        id: "apt",
        claims: Claimed::Not(BASE),
        oracle: Not(BASE),
        scenario: Tests(EVERY_IMAGE),
        faults: Not(BASE),
    },
    Row {
        id: "unbound",
        claims: Claimed::Ids(&["dns:", "services:resolver/", "services:resolver_tls/"]),
        oracle: Tests(&[
            "unbound_reads_every_file_this_build_writes_for_it",
            "a_client_s_lease_is_named_as_kea_hands_it_out",
            "unbound_asks_over_tls_as_the_build_says_or_not_at_all",
            "a_machine_s_own_name_is_answered_by_the_router_as_its_claim_asks",
            "systemd_analyze_scores_every_hardened_daemon_at_the_ceiling_its_walls_derive",
            "a_member_of_the_resolver_s_group_reaches_its_socket_as_its_unit_starts_and_reloads_it",
            "systemd_verifies_the_resolver_s_unit",
        ]),
        scenario: Tests(&["a_router_serves_its_network_to_a_machine_on_it"]),
        faults: Tests(&["a_router_serves_its_network_to_a_machine_on_it"]),
    },
    Row {
        id: "kea",
        claims: Claimed::Ids(&["services:dhcp", "dhcp:failover/"]),
        oracle: Tests(&[
            "kea_reads_every_file_this_build_writes_for_it",
            "two_keas_of_a_pair_share_their_leases_and_the_standby_serves_once_the_primary_is_gone",
            "a_pair_whose_channel_is_cut_is_served_by_its_primary_alone",
            "a_pair_started_apart_serves_twice_and_comes_back_to_one_server_once_it_meets",
            "a_pair_s_kea_refuses_a_stranger_s_certificate_a_client_without_one_and_all_but_the_failover",
            "a_member_given_no_certificate_serves_alone_as_the_primary_and_not_at_all_as_the_standby",
            "the_failover_lives_within_the_firewall_s_ceiling_on_its_port",
            "a_client_s_lease_is_named_as_kea_hands_it_out",
            "the_names_of_leases_written_by_anybody_are_held_to_what_a_lease_may_be_named",
            "systemd_analyze_scores_every_hardened_daemon_at_the_ceiling_its_walls_derive",
            "systemd_scores_every_unit_of_every_example_as_the_derivation_does",
        ]),
        scenario: Tests(&["a_router_serves_its_network_to_a_machine_on_it"]),
        faults: Tests(&["a_router_serves_its_network_to_a_machine_on_it"]),
    },
    Row {
        id: "ingress",
        claims: Claimed::Ids(&["ingress:"]),
        // The object the compiler of atomos-ingress-definition's record makes as the
        // facility makes it, twice alike; its maps and its program as the
        // loader asks for them are atomos-ingress's oracle; and the units
        // scored as the ceilings they say derive.
        oracle: Tests(&[
            "clang_compiles_the_program_the_module_builds_to_the_same_bytes_twice",
            "systemd_scores_every_unit_of_every_example_as_the_derivation_does",
        ]),
        // The gateway's verdicts and attachments asked on it, and its DHCP
        // flooded by the prober from the private network's wire.
        scenario: Tests(&["a_prober_asks_a_gateway_what_only_its_networks_can_answer"]),
        faults: Tests(BROKEN),
    },
    Row {
        id: "reflect",
        claims: Claimed::Ids(&["reflect:"]),
        // The reflector's own reader of the table the module writes, and
        // its two units scored as the ceilings they say derive.
        oracle: Tests(&[
            "what_the_build_writes_is_the_table_the_reflector_reads",
            "systemd_scores_every_unit_of_every_example_as_the_derivation_does",
        ]),
        // The gateway's networks asked by the prober from their wires: what
        // is reflected from one into another, and what is not.
        scenario: Tests(&["a_prober_asks_a_gateway_what_only_its_networks_can_answer"]),
        faults: Tests(BROKEN),
    },
    Row {
        id: "threats",
        claims: Claimed::Ids(&["dns:threats/"]),
        oracle: Tests(&[
            "unbound_refuses_what_a_feed_lists_and_lets_through_what_is_allowed",
            "systemd_scores_every_unit_of_every_example_as_the_derivation_does",
        ]),
        scenario: Tests(&["a_router_refuses_what_its_threat_feed_lists"]),
        // The feed's host unreachable for a fetch, and the version before
        // kept and refusing -- the operator's tests of steps, one a test; a
        // version that does not read, that would empty a large zone or that
        // is too large, refused by the fetcher's own tests.
        faults: Tests(&[
            "a_router_keeps_the_version_before_where_its_threat_feed_fails",
            "a_router_keeps_its_collection_s_version_before_where_a_fetch_fails",
            "a_router_keeps_its_firewall_s_set_where_a_fetch_fails",
            "a_router_refuses_a_version_that_would_empty_a_large_zone",
        ]),
    },
    Row {
        id: "drivers",
        claims: Claimed::Ids(&["hardware:"]),
        oracle: Tests(&[
            "every_package_a_category_names_is_a_package_debian_has",
            "every_x11_member_of_an_image_is_needed_by_a_library_of_it",
            "systemd_analyze_scores_every_hardened_daemon_at_the_ceiling_its_walls_derive",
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
        oracle: Tests(&[
            "the_system_names_itself_atomos_with_atomos_s_version",
            "a_description_a_shell_would_read_differently_is_written_as_it_was_meant",
        ]),
        scenario: Tests(EVERY_IMAGE),
        faults: Not(RUNS_NOTHING),
    },
    Row {
        id: "kernel",
        claims: Claimed::Ids(&["base:microcode", "base:firmware"]),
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
            "debian_s_kernel_has_no_blocked_module_built_in_and_none_needs_one_unlisted",
            "systemd_analyze_scores_every_hardened_daemon_at_the_ceiling_its_walls_derive",
        ]),
        scenario: Tests(EVERY_IMAGE),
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
        id: "authority",
        claims: Claimed::Ids(&["authority:"]),
        // The model's own compilation of the image's files, the program's
        // reading of its table, and systemd's own reading of the unit.
        oracle: Tests(&[
            "the_image_s_actions_are_compiled_into_the_authority_s_table",
            "systemd_analyze_scores_the_authority_s_unit_under_its_ceiling",
        ]),
        scenario: Tests(&[
            "atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one",
            "a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws",
        ]),
        // The unit masked, and polkit's name with nobody behind it, by the
        // breaking run.
        faults: Tests(BROKEN),
    },
    Row {
        id: "nss",
        claims: Claimed::Ids(&["nss:"]),
        oracle: Not(
            "it installs Debian's packages and enables the socket one of them ships, writing \
             nothing of its own",
        ),
        scenario: Tests(EVERY_IMAGE),
        faults: Tests(BROKEN),
    },
    Row {
        id: "openssl",
        claims: Claimed::Ids(&["system:openssl-policy"]),
        oracle: Tests(&[
            "unbound_asks_over_tls_as_the_build_says_or_not_at_all",
            "whose_openssl_configuration",
        ]),
        scenario: Tests(EVERY_IMAGE),
        faults: Not("it runs nothing a running machine could lose: one file and a link"),
    },
    Row {
        id: "trust",
        claims: Claimed::Ids(&["trust:", "cryptography:"]),
        oracle: Tests(&[
            "update_ca_certificates_puts_the_package_s_roots_and_the_module_s_as_the_module_writes_them",
        ]),
        scenario: Tests(EVERY_IMAGE),
        // The organisation's authority with its constraint taken away, in
        // the store and in the browser's policy: the name outside its
        // domain opens; put back, it is refused again.
        faults: Tests(&[
            "an_organisation_s_authority_opens_its_domain_s_sites_and_no_other_in_browser_and_curl",
        ]),
    },
    Row {
        id: "setup",
        claims: Claimed::Not(
            "none yet: a machine started into atomos Setup's target is roadmap M8.29's, which \
             starts a built image there to run the install program and claims what runs",
        ),
        oracle: Tests(&["systemd_verifies_every_line_of_the_target"]),
        scenario: Not(
            "atomos-testkit's atomos_setup_starts_as_the_uki_s_second_profile_and_measures_apart_from_the_system \
             starts the UKI's Setup profile on OVMF with a software TPM; a built image started into \
             the target is roadmap M8.29's",
        ),
        faults: Not(RUNS_NOTHING),
    },
    Row {
        id: "memory",
        claims: Claimed::Ids(&["memory:"]),
        oracle: Tests(&["systemd_reads_a_slice_s_bounds_as_a_share_of_this_machine_s_memory"]),
        scenario: Tests(&[
            "a_login_that_fills_memory_takes_itself_down_and_nothing_else",
            "a_desktop_machine_keeps_its_person_s_session_when_logins_fill_its_memory",
        ]),
        faults: Tests(&[
            "a_login_that_fills_memory_takes_itself_down_and_nothing_else",
            "a_desktop_machine_keeps_its_person_s_session_when_logins_fill_its_memory",
        ]),
    },
    Row {
        id: "layers",
        claims: Claimed::Ids(&["layers:", "exhaustion:"]),
        oracle: Tests(&[
            "systemd_reads_the_layers_slices_and_the_bounds_atomos_init_lays_over_them",
        ]),
        scenario: Tests(EVERY_IMAGE),
        faults: Tests(BROKEN),
    },
    Row {
        id: "updates",
        // And the receiver's interfaces, under the id roadmap M9.61 gives
        // it: a claim of the image as a whole, which the updater's units
        // make.
        claims: Claimed::Ids(&["updates:", "image:receiver_only_on_named_networks"]),
        oracle: Not(
            "systemd, systemd-boot and atomos-update read what it writes on the running \
             machine alone, which the scenarios update and start again",
        ),
        scenario: Tests(&[
            "a_version_pushed_into_the_other_slot_starts_and_is_marked_good",
            "a_machine_a_generation_behind_is_pushed_each_barrier_and_each_marked_good_first",
            "a_desktop_s_person_holding_an_inhibitor_is_restarted_only_once_it_is_let_go",
        ]),
        faults: Tests(&[
            "a_version_pushed_that_never_starts_falls_back_to_the_version_before_said",
            "a_publication_cut_off_while_it_pushes_and_run_again_goes_on_where_the_machine_is",
            "a_push_whose_line_is_cut_in_its_system_is_taken_up_and_the_rest_alone_carried",
            "a_rest_changed_under_the_same_name_is_refused_never_stitched_and_written_whole_after",
            "a_publication_for_another_machine_is_refused_by_its_key_and_by_the_machine_s_receiver",
            "a_client_without_an_administrator_s_certificate_is_refused_before_any_byte_is_read",
            "a_version_on_trial_whose_tpm_device_comes_late_waits_for_it_and_is_marked_good",
            "a_version_on_trial_whose_ruleset_does_not_load_falls_back_at_the_check_s_first_failure",
        ]),
    },
    Row {
        id: "sleep",
        claims: Claimed::Ids(&["system:sleep/", "power:"]),
        // systemd's own reading of the power service's two units, and its
        // score of the service under its ceiling; the program's own reader
        // of its socket is the program, which the claim asks on the
        // machine. The sleep files logind and systemd read at run time,
        // which the claims system:sleep/lid and system:sleep/refused ask of
        // the running machine.
        oracle: Tests(&[
            "systemd_verifies_the_power_service_s_units",
            "systemd_scores_every_unit_of_every_example_as_the_derivation_does",
        ]),
        // Every image; and a kiosk and a desktop session's machine, each
        // asked on the power service's socket.
        scenario: Tests(&[
            "a_configuration_becomes_a_machine_that_starts",
            "the_flagship_bound_by_atomos_test_holds_every_claim",
            "a_kiosk_s_power_service_answers_on_systemd_s_socket_and_says_the_machine_s_defaults",
            "a_desktop_session_s_power_service_answers_on_systemd_s_socket_and_is_started_by_it",
        ]),
        // The power service stopped by systemd and started again by the
        // next call on its socket; and stopped with its socket in the
        // breaking run, and asked back.
        faults: Tests(&[
            "a_kiosk_s_power_service_answers_on_systemd_s_socket_and_says_the_machine_s_defaults",
            "the_flagship_bound_by_atomos_test_holds_every_claim",
        ]),
    },
    Row {
        id: "networkmanager",
        claims: Claimed::Ids(&["networks:backend"]),
        oracle: Tests(&["networkmanager_reads_the_settings_this_build_writes_for_it"]),
        scenario: Tests(&["a_router_serves_its_network_to_a_machine_on_it"]),
        faults: Tests(&[
            "a_router_serves_its_network_to_a_machine_on_it",
            "a_gateway_whose_ruleset_does_not_load_brings_no_card_up_and_answers_nothing",
        ]),
    },
    Row {
        id: "networks",
        claims: Claimed::Ids(&["networks:", "isolation:leak/"]),
        oracle: Tests(&[
            "unbound_reads_every_file_this_build_writes_for_it",
            "kea_reads_every_file_this_build_writes_for_it",
            "nmcli_reads_every_profile_as_written",
            "the_names_a_router_answers_fail_from_the_network_while_their_breakers_hold",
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
        claims: Claimed::Ids(&[
            "firewall:",
            "traffic:",
            "services:resolver_closed/",
            "services:resolver_tls_closed/",
            "services:ntp_closed/",
        ]),
        oracle: Tests(&[
            "nftables_accepts_every_ruleset_this_module_writes",
            "every_claim_about_the_ruleset_is_answered_by_nftables_itself",
        ]),
        scenario: Tests(&[
            "a_prober_asks_a_gateway_what_only_its_networks_can_answer",
            "a_hub_and_its_machine_behind_a_router_each_hold_the_endpoint_s_accept_from_the_other_alone",
        ]),
        faults: Tests(&[
            "a_router_serves_its_network_to_a_machine_on_it",
            "a_gateway_whose_ruleset_does_not_load_brings_no_card_up_and_answers_nothing",
        ]),
    },
    Row {
        id: "ssh",
        claims: Claimed::Ids(&["ssh:"]),
        oracle: Tests(&[
            "sshd_reads_the_file_this_build_writes_for_it",
            "sshd_gives_sftp_to_the_persons_alone",
            "the_register_s_ssh_lists_are_the_highest_the_image_s_openssh_offers",
            "the_image_s_openssh_reads_the_machine_s_client_block_and_refuses_a_classical_server",
        ]),
        scenario: Tests(&[
            "a_machine_keeps_the_host_key_its_first_boot_made",
            "a_machine_whose_vault_keeps_no_key_keeps_it_sealed_to_its_tpm_across_reboots",
            "a_person_without_a_shell_moves_files_by_sftp_and_an_rsa_key_is_refused",
            "a_machine_s_ssh_agrees_the_register_s_algorithms_alone",
        ]),
        faults: Tests(&[
            "a_machine_keeps_the_host_key_its_first_boot_made",
            "a_machine_whose_vault_keeps_no_key_keeps_it_sealed_to_its_tpm_across_reboots",
        ]),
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
        claims: Claimed::Ids(&["time:", "services:ntp/"]),
        // The program's own reader of the file this build writes, and
        // systemd's own reading of the units.
        oracle: Tests(&[
            "the_time_service_s_file_is_written_with_the_writer_its_program_reads",
            "systemd_scores_every_unit_of_every_example_as_the_derivation_does",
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
        scenario: Tests(&["the_flagship_bound_by_atomos_test_holds_every_claim"]),
        faults: Not(RUNS_NOTHING),
    },
    Row {
        id: "kiosk",
        claims: Claimed::Ids(&["kiosk:"]),
        oracle: Tests(&["the_browser_s_policy_is_json_and_takes_away_what_a_kiosk_has_no_use_for"]),
        scenario: Tests(&[
            "a_kiosk_starts_from_its_disk_into_the_page_it_shows",
            "a_virtual_machine_boots_from_the_disk_the_installer_wrote",
        ]),
        faults: Tests(&["a_virtual_machine_boots_from_the_disk_the_installer_wrote"]),
    },
    Row {
        id: "desktop",
        claims: Claimed::Ids(&["desktop:"]),
        oracle: Not(
            "what reads its file is GIO, whose resolution the claim `desktop:opens/text/html` \
             asks of the booted machine; Debian's `gio` is no oracle package yet",
        ),
        // And the faces it lays (the fonts library): fontconfig on the
        // booted machine, asked by `fc-list` and `fc-match` what it reads
        // of the faces and their order; Chromium and the Text Editor
        // drawing a page of every script with and without them; and the
        // Text Editor drawing Han on a machine of each region's locale; and
        // Chromium drawing the emoji of every version of Unicode in colour.
        scenario: Tests(&[
            "a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws",
            "a_desktop_machine_keeps_the_firmware_s_logo_until_its_session_fades_in_through_it",
            "a_desktop_draws_every_catalogue_and_every_script_with_its_faces",
            "a_desktop_draws_the_emoji_of_every_unicode_version_in_colour",
            "a_session_draws_han_in_the_forms_of_its_locale_s_region",
        ]),
        faults: Not(RUNS_NOTHING),
    },
    Row {
        id: "media",
        claims: Claimed::Ids(&["media:"]),
        // systemd's own measure of each confined unit, and Debian's index
        // of the stack's closure.
        oracle: Tests(&[
            "systemd_analyze_scores_the_sound_stack_s_services_under_their_ceilings",
            "the_media_stack_s_closure_is_measured_and_holds_neither_rtkit_nor_polkit",
        ]),
        scenario: Tests(&["a_desktop_session_plays_and_records_sound_through_its_card"]),
        // PipeWire killed by SIGKILL under a person's session: a new process
        // by its unit's Restart=on-failure or its socket, and the tone plays
        // again.
        faults: Tests(&["a_desktop_session_plays_and_records_sound_through_its_card"]),
    },
    Row {
        id: "storage",
        claims: Claimed::Ids(&["storage:", "mounts:", "state:"]),
        oracle: Tests(&["systemd_verifies_every_mount_under_the_name_it_insists_on"]),
        scenario: Tests(&["a_virtual_machine_boots_from_the_disk_the_installer_wrote"]),
        // Its power lost with the pool mounted -- the reset button -- and
        // every claim of the pool's asked again; its power cut with the pool
        // imported and never exported, and the pool imported again as its
        // own (M19.51); and that pool started as another host's, refused and
        // nothing of it mounted (M19.52); a reboot asked while the pool is
        // created, waiting for it and failing nothing, the start after
        // importing it (M19.58); a pool whose GUID could not be kept let go
        // and kept at the next start (M0.358); a mirror started with a member
        // absent, then with it back, and filled; a RAIDZ2 a disk short at
        // its creation, two absent, all absent, and back (M0.358); and an
        // encrypted pool's key unit given a key that is no longer a
        // dataset's, and no room to make one (M0.358); and a dataset the
        // pool lost while the machine was off, said and never made again,
        // what keeps its state there held (M19.68).
        faults: Tests(&[
            "atomos_test_opens_a_copy_of_the_vault_and_never_the_operator_s",
            "a_dataset_its_pool_lost_is_said_and_held_and_never_made_again_empty",
            "an_encrypted_pool_opens_its_early_datasets_before_its_vault_and_the_rest_after",
            "a_machine_whose_power_is_cut_imports_its_own_pool_at_the_next_start_without_force",
            "a_pool_another_host_left_imported_is_refused_and_nothing_of_it_mounted",
            "a_pool_created_during_a_shutdown_is_whole_or_made_anew_and_imported_at_the_next_start",
            "a_pool_whose_guid_cannot_be_kept_is_let_go_and_the_next_start_keeps_it",
            "a_mirror_started_without_a_member_is_imported_degraded_and_heals_once_it_is_back",
            "a_raidz_is_refused_short_of_a_disk_imported_without_two_refused_without_all_and_heals",
        ]),
    },
    Row {
        id: "backup",
        claims: Claimed::Ids(&["backup:"]),
        // OpenSSH verifying the signature a snapshot carries, as the
        // snapshot's program makes it, and reading the options its client
        // reaches an endpoint with as the cryptography register's lists;
        // real ZFS and a real sshd running what this writes, in the
        // scenario; and each kind of call the programs make of `zfs`
        // answered by OpenZFS as recorded, to which the testkit holds the
        // model their tests run against.
        oracle: Tests(&[
            "openssh_verifies_the_signature_a_snapshot_carries_and_refuses_one_changed",
            "the_image_s_openssh_reads_the_client_s_options_as_the_register_s_lists",
            "a_hub_pulls_its_machine_raw_and_the_machine_restores_from_it_read_whole",
            "a_machine_with_a_pool_answers_the_backup_s_calls_as_openzfs_was_recorded",
        ]),
        // A machine with a pool and its hub, each booted beside the other:
        // pulled raw from bookmarks by the hub's own units on its own ZFS,
        // fetched back and read whole; and a restore order its next image
        // carries, published to it, carried out across its starts and
        // confirmed, and one on a pool that kept no bookmark of it, restored
        // by the machine's signature on the installation that made it
        // (M10.43); and a snapshot named ten years ahead, the hub going on
        // past it by the chain and the restore's newest the one the machine
        // took last (M10.58); and a router whose pool holds the early key's
        // datasets alone, pulled by the hub it provides the network of
        // (assurance-r14-1).
        scenario: Tests(&[
            "a_hub_pulls_its_machine_raw_and_the_machine_restores_from_it_read_whole",
            "a_hub_pulls_a_router_whose_pool_holds_the_early_key_s_datasets_alone",
            "a_snapshot_named_ten_years_ahead_stops_no_later_backup_and_is_never_the_newest",
            "a_published_restore_order_puts_the_backup_in_place_across_two_starts_and_its_confirmation_destroys_what_was_kept_aside",
            "a_pool_without_a_bookmark_is_restored_by_its_signature_and_an_order_the_hub_cannot_carry_restarts_nothing",
        ]),
        // A stream tampered with, a plain send, a list that is none of the
        // backup's, a snapshot received as another, every request and scope
        // the endpoint does not have, a send cut short, a dataset in the
        // clear or with a property of its own, and what was checked received
        // onto afterwards, an older snapshot handed back under a newer name
        // or GUID, a link where a moment marker's directory belongs, and on
        // a machine booted with its hub an order of a moment the hub never
        // held and one of an older backup under a newer moment's name, and
        // on a machine installed anew an order of a backup of the
        // installation before it, whose key it does not hold, each of which
        // restarts nothing; and a restore stopped by SIGKILL right
        // after its record, right before it, and between moving a dataset
        // aside and making it unmountable, each carried out exactly once;
        // and a check stopped by SIGKILL while it reads, whose key the next
        // check lets go of first; files of 1 PiB and `MAX_LFS_FILESIZE`
        // never written, a marker's directory a service renames at each
        // step, a dataset full beside two whole, a block altered in the
        // stream with its checksums written anew, a volume and a descendant
        // a hub sends, at both receivers, the staging without its
        // `volmode`, and on a real hub a volume received with its tree's
        // `volmode` left out and the thinning of a volume and a descendant
        // a pull refused; and the machine's clock set ten years ahead by
        // root for one snapshot.
        faults: Tests(&[
            "a_snapshot_named_ten_years_ahead_stops_no_later_backup_and_is_never_the_newest",
            "a_restore_stopped_right_after_its_record_is_left_alone_at_the_next_start_and_one_stopped_right_before_it_is_recorded_then",
            "a_restore_stopped_once_it_is_recorded_is_found_carried_out_and_left_alone_at_the_next_start",
            "a_restore_stopped_right_before_its_record_is_taken_up_and_recorded_at_the_next_start",
            "a_dataset_kept_aside_by_a_restore_stopped_right_after_its_move_is_never_mounted",
            "the_former_order_of_the_records_leaves_a_restore_stopped_between_them_never_recorded",
            "a_hub_pulls_its_machine_raw_and_the_machine_restores_from_it_read_whole",
            "a_pool_without_a_bookmark_is_restored_by_its_signature_and_an_order_the_hub_cannot_carry_restarts_nothing",
            "a_machine_installed_anew_opens_no_backup_of_the_installation_before_and_changes_nothing",
            "a_marker_names_the_moment_asked_another_or_none",
            "what_else_stands_in_the_place_is_moved_aside_never_followed",
            "a_list_that_is_none_a_snapshot_that_is_another_and_a_clone_fail_the_pull",
            "it_refuses_a_login_a_scope_and_a_request_it_does_not_have",
            "a_send_cut_short_lets_its_hold_go_and_an_unknown_base_is_sent_whole",
            "a_fetch_held_to_what_the_hub_listed_and_a_tampered_stream_refused",
            "a_dataset_in_the_clear_under_another_root_or_key_or_with_a_property_of_its_own_is_never_restored",
            "a_restore_order_is_fetched_and_what_is_received_after_its_check_is_never_put_in_place",
            "a_checked_restore_is_put_in_place_as_the_machine_starts_and_confirmed_once",
            "a_marker_that_cannot_be_written_holds_back_its_dataset_alone_and_fails_the_run_once_done",
            "a_slow_dataset_is_read_beside_the_others_says_how_far_it_is_and_a_check_stopped_reading_it_leaves_no_key_that_stops_the_next",
            "a_check_reads_only_what_is_allocated_and_refuses_one_dataset_alone_beside_two_whole_ones",
            "a_tree_deeper_than_a_dataset_s_read_takes_is_refused_alone_and_the_pool_s_other_datasets_are_restored_across_the_order_s_restart",
            "a_service_that_fills_its_dataset_holds_back_its_own_marker_alone_and_two_that_fill_the_pool_every_snapshot",
            "a_volume_or_a_descendant_received_below_the_staging_reaches_no_device_and_the_next_fetch_is_whole",
            "a_hub_receives_a_volume_as_no_device_and_its_thinning_takes_away_what_a_pull_refused",
            "nothing_is_sent_back_from_a_generation_that_is_not_sealed",
            "a_dataset_a_machine_sent_in_the_clear_is_refused_never_pulled_onto_and_thinned_away",
            "the_thinning_takes_away_what_a_pull_refused_whatever_its_type_and_the_time",
            "a_dataset_the_hub_sends_otherwise_is_refused_alone_and_taken_away_whole",
            "a_dataset_the_check_refused_stays_as_it_is_and_the_order_pending_fetches_it_anew_as_of_its_moment",
            "a_dataset_whose_read_was_stopped_stays_fetched_and_is_put_in_place_at_a_later_start",
            "a_release_takes_away_a_volume_beside_what_a_fetch_left",
        ]),
    },
    Row {
        id: "health",
        claims: Claimed::Ids(&["health:"]),
        // What smartd runs under, scored by systemd against Debian's unit;
        // the configuration is read by smartd itself on the machine, which
        // says each disk it took from it.
        oracle: Tests(&[
            "systemd_analyze_scores_every_hardened_daemon_at_the_ceiling_its_walls_derive",
        ]),
        scenario: Tests(&["a_virtual_machine_boots_from_the_disk_the_installer_wrote"]),
        // smartd stopped in the breaking run of a machine with a SATA and an
        // NVMe disk, and asked again whether it watches them.
        faults: Tests(&["a_virtual_machine_boots_from_the_disk_the_installer_wrote"]),
    },
    Row {
        id: "journal",
        claims: Claimed::Ids(&["journal:", "diagnostics:"]),
        oracle: Tests(&[
            "journald_reads_the_drop_ins_this_build_writes_without_a_word_about_them",
            "each_level_is_read_back_from_the_journal_it_belongs_in",
        ]),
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
        id: "telemetry",
        claims: Claimed::Ids(&["telemetry:"]),
        // The program's own reader of what the module writes, and systemd's
        // score of the unit it runs under.
        oracle: Tests(&[
            "what_the_build_writes_is_what_the_program_reads",
            "systemd_scores_every_unit_of_every_example_as_the_derivation_does",
        ]),
        // The machine booted with a receiver of the test's own, which first
        // admits another project's clients alone, then the project's, and
        // goes away and comes back: every entry taken. And with a security
        // receiver beside it, which takes a logon as OCSF classes it and
        // nothing else (roadmap M7.55).
        scenario: Tests(&[
            "a_machine_ships_its_journal_and_metrics_and_loses_no_line_while_its_receiver_is_away",
            "a_machine_sends_its_security_receiver_a_logon_classed_by_ocsf_and_nothing_else",
        ]),
        // And the security shipper's enforced profile broken by its effect:
        // a file outside its own refused it, the kernel's record read.
        faults: Tests(&[
            "a_machine_ships_its_journal_and_metrics_and_loses_no_line_while_its_receiver_is_away",
            "the_security_shipper_s_enforced_profile_refuses_it_a_file_outside_its_own",
        ]),
    },
    Row {
        id: "k3s",
        claims: Claimed::Ids(&["k3s:"]),
        // The cluster's authorities read by OpenSSL as the roots k3s takes
        // them for: CA, path length zero, certificates alone.
        oracle: Tests(&["openssl_reads_each_cluster_authority_as_a_root_for_certificates_alone"]),
        // Three servers booted beside each other, every claim held; then one
        // of them stopped where it is a minute, and every claim asked again
        // while it is gone. And a member asking its resolvers over TLS,
        // whose pods are told of its own resolver alone (roadmap M5.245).
        scenario: Tests(&[
            "a_cluster_of_three_servers_is_healthy_and_keeps_its_quorum_when_one_is_gone",
            "a_member_s_pods_are_told_of_its_own_resolver_alone_which_asks_nothing_in_the_clear",
        ]),
        faults: Tests(&[
            "a_cluster_of_three_servers_is_healthy_and_keeps_its_quorum_when_one_is_gone",
        ]),
    },
    Row {
        id: "services",
        claims: Claimed::Ids(&[
            "services:enabled/",
            "services:running/",
            "services:steady/",
            "services:listens/",
            "services:command/",
            "services:confined/",
            "services:package/",
            "services:reads/",
            "services:reachable/",
            "services:unreachable/",
            "services:narrowed/",
            "services:device/",
            "services:groups/",
            "services:device_rules",
            "services:requires/",
            "services:credential/",
            "services:given/",
            "services:after_the_keyring/",
            "services:kept/",
            "services:kept_in/",
            "services:capabilities/",
            "services:family/",
            "services:root/",
            "services:executes/",
        ]),
        oracle: Tests(&[
            "systemd_verifies_the_unit_a_service_is_written_as",
            "systemd_scores_every_unit_of_every_example_as_the_derivation_does",
        ]),
        // M3.22's first slice: what a service is, written and claimed --
        // booted by the threat protection's gateway, whose page is narrowed
        // to a country (decision 0092), every claim broken and mended. Its
        // second: the devices its words open and no other on a running
        // kernel, nothing written but its own places, and what it keeps
        // through an update the atomos way. Its third: a tunnel its project
        // brings itself, holding its grants alone, its key from the vault.
        scenario: Tests(&[
            "a_router_refuses_what_its_threat_feed_lists",
            "a_service_opens_the_devices_its_words_grant_and_writes_its_own_places_alone",
            "a_service_keeps_what_it_wrote_on_its_dataset_through_an_update",
            "a_tunnel_its_project_brings_holds_its_grants_alone_and_reads_its_key",
        ]),
        faults: Tests(&[
            "a_router_refuses_what_its_threat_feed_lists",
            "a_service_opens_the_devices_its_words_grant_and_writes_its_own_places_alone",
        ]),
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
    Row {
        id: "zfs",
        claims: Claimed::Not(
            "what it installs is loaded by the storage module on ZFS, whose claims ask the \
             running module and its signer (M19.4); until then the kernel's own refusal of an \
             unsigned module is hardening:modules/signed_only",
        ),
        // The module's signature by OpenSSL, the package by dpkg, the
        // programs' libraries by readelf, and two builds compared.
        oracle: Tests(&[
            "openzfs_is_built_for_the_image_s_kernel_signed_and_installed_the_same_twice",
        ]),
        scenario: Tests(&["a_machine_with_a_pool_loads_the_openzfs_its_build_signed"]),
        faults: Not(
            "it runs nothing a machine could lose; a kernel update that the module must be \
             built anew for is the pools' fault injection, M19.11",
        ),
    },
];

/// Every test's source, where a row's tests are looked for: the modules' --
/// beside their code too, where a program a module writes is run by its
/// tests -- the settings', the acceptance tests'.
fn sources() -> String {
    // Each by its path, which the affected selection reads (M0.27). The
    // crate's own source and tests are read whole, every directory below
    // `src` and `tests` with them, so that a module's tests in a file of
    // their own, and a test file split into a directory of its own, stay
    // read.
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = String::new();
    let mut directories: Vec<std::path::PathBuf> = [
        // The restore's check and the moment markers' directories, a
        // program of its own (M10.59).
        "../atomos-backup/src",
        "../atomos-settings/tests",
        // The cluster's authorities, held to OpenSSL where they are made.
        "../atomos-pki/tests",
        // The lease names' program held to a file of leases anybody wrote,
        // on the network's file of names as the kea module writes it.
        "../atomos-lease-names/tests",
        "../atomos-cli/tests",
        "../atomos-cli/tests/qemu",
        // The authority's table, which the build compiles as it makes the
        // image's caches.
        "../atomos-engine/src/image_caches",
    ]
    .into_iter()
    .map(|directory| here.join(directory))
    .collect();
    let mut below = vec![here.join("src"), here.join("tests")];
    while let Some(directory) = below.pop() {
        for entry in std::fs::read_dir(&directory)
            .expect("a directory of tests")
            .flatten()
        {
            if entry.file_type().expect("its type").is_dir() {
                below.push(entry.path());
            }
        }
        directories.push(directory);
    }
    for directory in directories {
        for entry in std::fs::read_dir(&directory)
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

/// The module of the crate a source file is of: the file's name, or its
/// folder's for a folder module's `mod.rs` and for its tests' file of their
/// own, `tests.rs` -- as the inline tests of `x.rs` are of `x`.
fn module_of(path: &Path) -> String {
    let stem = path.file_stem().and_then(|name| name.to_str());
    let named = if matches!(stem, Some("mod" | "tests")) {
        path.parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
    } else {
        stem
    };
    named.unwrap_or_default().to_owned()
}

/// Every source file below `directory`, with its path.
fn every_source(directory: &Path, found: &mut Vec<(std::path::PathBuf, String)>) {
    for entry in std::fs::read_dir(directory).expect("a directory").flatten() {
        let path = entry.path();
        if path.is_dir() {
            every_source(&path, found);
        } else if path.extension().is_some_and(|kind| kind == "rs") {
            let text = std::fs::read_to_string(&path).expect("readable");
            found.push((path, text));
        }
    }
}

#[test]
fn only_the_backup_s_endpoint_logs_in_to_a_program_of_its_own() {
    // CONTRIBUTING "The account pattern": an account logged in at by keys
    // alone takes its one program as its shell, and that is the one case of
    // a shell -- the backup's endpoint (Q-454). Another is a decision, and
    // its row here with it.
    let mut found = Vec::new();
    every_source(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut found,
    );
    let asking: Vec<String> = found
        .iter()
        .filter(|(path, _)| !path.ends_with("account.rs"))
        .flat_map(|(path, text)| {
            text.lines()
                .filter(|line| line.contains("account::restricted("))
                .map(move |line| format!("{}: {}", path.display(), line.trim()))
        })
        .collect();
    assert_eq!(asking.len(), 1, "{asking:#?}");
    assert!(
        asking[0].contains("backup/mod.rs") && asking[0].contains("ENDPOINT_PROGRAM)"),
        "{asking:#?}"
    );
}

#[test]
fn an_account_of_a_name_no_list_gives_is_declared_for_what_the_configuration_declares_alone() {
    // Roadmap M15.108: an account atomos makes for itself is declared from
    // its entry of `atomos_config::accounts::ATOMOS` (`account::service`),
    // or a family's (`account::of_family`), so that the build's check knows
    // it. An account by a bare name -- a person, or a declared service -- is
    // the configuration's: the users module declares the ones `users`
    // declares (`account::of_user`), and the services module a project's
    // own service's (`account::of_project_service`), once, by the
    // declaration `atomos_config::accounts::of_services` (the coordinator's
    // ruling 5 on train N; what it declares is held to that declaration by
    // the next test). Nothing outside the account module writes an
    // account's fields itself (roadmap M3.207: the accounts' composer
    // writes the databases).
    let mut found = Vec::new();
    every_source(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut found,
    );
    let naming: Vec<String> = found
        .iter()
        .filter(|(path, _)| module_of(path) != "account")
        .flat_map(|(path, text)| {
            let module = module_of(path);
            text.lines()
                .filter(|line| {
                    line.contains("account::of_user(")
                        || line.contains("account::of_project_service(")
                        || line.contains("account::system_account(")
                        || line.contains("resource::Account {")
                        || line.contains("Resource::Account(")
                })
                .map(move |line| format!("{module}: {}", line.trim()))
        })
        .collect();
    assert_eq!(naming.len(), 2, "{naming:#?}");
    assert!(
        naming
            .iter()
            .any(|line| line.starts_with("users: ") && line.contains("account::of_user(")),
        "{naming:#?}"
    );
    assert!(
        naming
            .iter()
            .any(|line| line.starts_with("services: ")
                && line.contains("account::of_project_service(")),
        "{naming:#?}"
    );
}

/// The coordinator's ruling 5 on train N (M3.22, M15.108): the services
/// module declares the accounts and groups of a project's own services by
/// the project's declaration of them (`atomos_config::accounts::of_services`)
/// and by nothing else -- each service's account and the group of its own
/// name, and each group alone atomos gives the devices they are granted --
/// the declaration the build holds the image to (`atomos_engine::derived`).
/// Either breaker fails it: a service whose account the declaration lacks
/// is made and not declared, an account no service has is declared and not
/// made. Technique: partition -- a service granted nothing, words needing
/// both groups of atomos's, `audio` alone, which needs the microphones'.
/// Oracle: the declaration, against the names the accounts' composer adds
/// to the stand-in image's `/etc/passwd` and `/etc/group` from what the
/// module declares (roadmap M3.207).
#[test]
fn the_services_module_declares_the_accounts_and_groups_the_project_declares_and_no_other() {
    use atomos_modulekit::module::Legacy as _;
    let names = |image: &atomos_modulekit::rootfs::Rootfs, path: &str| -> BTreeSet<String> {
        let text = image.read(path).map_or_else(String::new, |bytes| {
            String::from_utf8_lossy(bytes).into_owned()
        });
        text.lines()
            .filter_map(|line| line.split(':').next())
            .map(str::to_owned)
            .collect()
    };
    let service = |name: &str, devices: &str| {
        format!("  - name: {name}\n    command: [/usr/bin/sleep, infinity]\n{devices}")
    };
    for services in [
        service("store", ""),
        format!(
            "{}{}",
            service("sensors", "    devices: [gpio, microphone, camera, kvm]\n"),
            service("store", "")
        ),
        service("player", "    devices: [audio]\n"),
    ] {
        let source = format!("networks:\n  - network: home\nservices:\n{services}");
        let config = common::on(common::RELEASE_PAGE.0, &source);
        let declared = atomos_config::accounts::of_services(&config);
        let mut image = common::image();
        let before = (names(&image, "/etc/passwd"), names(&image, "/etc/group"));
        common::accounts::made(&mut image, move |out| {
            atomos_modules::services::Services.declare(&config, out)
        })
        .unwrap_or_else(|why| panic!("{source}: {why}"));
        let made = |path: &str, before: &BTreeSet<String>| -> BTreeSet<String> {
            names(&image, path).difference(before).cloned().collect()
        };
        assert_eq!(
            made("/etc/passwd", &before.0),
            declared.accounts,
            "{source}"
        );
        let own: BTreeSet<String> = declared
            .accounts
            .iter()
            .cloned()
            .chain(declared.groups.iter().map(|group| (*group).to_owned()))
            .collect();
        assert_eq!(made("/etc/group", &before.1), own, "{source}");
    }
}

#[test]
fn every_module_has_its_row_and_every_test_a_row_names_is_there() {
    let registry = atomos_modules::registry().expect("the registry");
    let modules: Vec<&str> = registry
        .ordered()
        .map(|module| module.id().word())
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

#[test]
fn every_module_names_the_claims_it_makes_and_each_is_made() {
    // A module that changes the machine says what of it is asked on the
    // running machine (M0.17): one beginning of a claim's id at least, each
    // one the derivation writes or a configuration derives -- or why it
    // asks nothing of its own.
    let written = derivation_strings();
    let derived = derived_ids();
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
                    let made = written.iter().any(|string| string.starts_with(beginning))
                        || derived.keys().any(|id| id.starts_with(beginning));
                    if !made {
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
        "sockets:",
        "every image's: the inventory of the running machine's sockets and bus names, each \
         attributed to its unit and every TCP listener held to `openings` (roadmap M3.170), \
         which no one module makes",
    ),
    (
        "system:root",
        "the root's own: Debian's root account, with no password, which no module sets",
    ),
    (
        "system:services/no_start_policy",
        "every image's: the policy the package step holds dpkg's scripts to and takes away \
         again (M15.30), which no configuration names",
    ),
    (
        "system:caches/",
        "every image's: the caches the build makes from the finished tree rather than at a \
         start (M15.102), which no configuration names",
    ),
];

/// The beginnings the rows name, and those of the claims no module makes.
fn named_beginnings() -> Vec<&'static str> {
    ROWS.iter()
        .filter_map(|row| match row.claims {
            Claimed::Ids(beginnings) => Some(beginnings),
            Claimed::Not(_) => None,
        })
        .flatten()
        .copied()
        .chain(NO_MODULE_S.iter().map(|(beginning, _)| *beginning))
        .collect()
}

/// Strings in the derivation shaped as a claim's id that are not one.
const NOT_CLAIMS: &[(&str, &str)] = &[
    (
        "group:adm:r-x",
        "an entry of an access control list, as `getfacl` writes it",
    ),
    (
        "open:memory-file",
        "a word of the write-xor-execute test program's line, the memory \
         file a person's host spawn leaves open (`hardening/write_xor_execute.rs`)",
    ),
];

#[test]
fn every_claim_the_derivation_makes_is_a_module_s_or_said_whose() {
    // The other way round: a claim no module names is one nobody answers
    // for when it changes (M0.17). Every string the derivation writes in
    // the shape of an id -- an area, a colon, and a facet or a part filled
    // in -- begins as a module names it, or is one of the few that are
    // nobody's module's. Read as Rust, not as text: an id handed to a
    // helper, chosen in a `match` or written in a macro is a string all
    // the same, and the tests' made-up ids are not the derivation's. An id
    // whose facet is filled in at once (`networks:answers/{on}/{name}`) is matched by its
    // area here; the claims every variant derives hold its whole id.
    let named = named_beginnings();
    let mut unowned = BTreeSet::new();
    for written in derivation_strings() {
        let Some((id, filled)) = id_beginning(&written) else {
            continue;
        };
        let owned = named
            .iter()
            .any(|beginning| id.starts_with(beginning) || (filled && beginning.starts_with(id)));
        if !owned && !NOT_CLAIMS.iter().any(|(not, _)| *not == written) {
            unowned.insert(written);
        }
    }
    assert!(
        unowned.is_empty(),
        "claims no module names, nor NO_MODULE_S:\n{}",
        unowned.into_iter().collect::<Vec<_>>().join("\n")
    );
}

#[test]
fn every_claim_a_configuration_derives_is_a_module_s_or_said_whose() {
    // What the reading of the source cannot see, the derivation says: each
    // claim every variant, fixture and example derives, by its whole id,
    // begins as a module names it.
    let named = named_beginnings();
    let unowned: Vec<String> = derived_ids()
        .into_iter()
        .filter(|(id, _)| !named.iter().any(|beginning| id.starts_with(beginning)))
        .map(|(id, from)| format!("{id} (from {from})"))
        .collect();
    assert!(
        unowned.is_empty(),
        "claims no module names, nor NO_MODULE_S:\n{}",
        unowned.join("\n")
    );
}

/// Every claim's id the configurations derive, and the first configuration
/// that derives it.
fn derived_ids() -> BTreeMap<String, String> {
    let mut ids = BTreeMap::new();
    for (from, config) in common::projects::every_configuration() {
        for claim in atomos_config::expectations::derive(&config) {
            ids.entry(claim.id).or_insert_with(|| from.clone());
        }
    }
    ids
}

/// A string's beginning as a claim's id, up to its first filled-in part,
/// and whether one follows: `None` for a string not shaped as an id.
fn id_beginning(written: &str) -> Option<(&str, bool)> {
    let (area, rest) = written.split_once(':')?;
    let mut letters = area.chars();
    let shaped = letters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase())
        && letters
            .all(|letter| letter.is_ascii_lowercase() || letter.is_ascii_digit() || letter == '_')
        && rest.chars().next().is_some_and(|first| {
            first.is_ascii_lowercase() || first.is_ascii_digit() || first == '_' || first == '{'
        });
    if !shaped {
        return None;
    }
    let end = written.find('{').unwrap_or(written.len());
    Some((&written[..end], end < written.len()))
}

/// Every string literal in the derivation's source, outside its tests and
/// its documentation, macro arguments included.
fn derivation_strings() -> Vec<String> {
    use syn::visit::Visit;

    struct Strings(Vec<String>);
    impl<'ast> Visit<'ast> for Strings {
        // Documentation and `cfg`: neither writes a claim.
        fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}
        fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
            let tests = module.attrs.iter().any(|attribute| {
                attribute.path().is_ident("cfg")
                    && attribute
                        .parse_args::<syn::Ident>()
                        .is_ok_and(|what| what == "test")
            });
            if !tests {
                syn::visit::visit_item_mod(self, module);
            }
        }
        fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
            self.0.push(literal.value());
        }
        // A macro's arguments are tokens to syn, not expressions.
        fn visit_macro(&mut self, called: &'ast syn::Macro) {
            let tokens = syn::buffer::TokenBuffer::new2(called.tokens.clone());
            strings_in(tokens.begin(), &mut self.0);
        }
    }

    // Every module of the expectations, each of its files, but a test
    // module's in a file of its own, which no derivation runs, as it does
    // not an inline one.
    let mut found = Vec::new();
    every_source(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../atomos-config/src/expectations"),
        &mut found,
    );
    let parsed: Vec<(std::path::PathBuf, syn::File)> = found
        .into_iter()
        .map(|(path, source)| {
            let file = syn::parse_file(&source).unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            });
            (path, file)
        })
        .collect();
    let for_tests: BTreeSet<std::path::PathBuf> = parsed
        .iter()
        .flat_map(|(path, file)| atomos_testkit::workspace::declared_for_tests(path, file))
        .collect();
    let mut strings = Strings(Vec::new());
    for (path, file) in &parsed {
        if !for_tests.contains(path) {
            strings.visit_file(file);
        }
    }
    strings.0
}

/// The string literals among tokens, in groups too.
fn strings_in(mut cursor: syn::buffer::Cursor<'_>, found: &mut Vec<String>) {
    while !cursor.eof() {
        if let Some((inner, _, _, after)) = cursor.any_group() {
            strings_in(inner, found);
            cursor = after;
        } else if let Some((literal, after)) = cursor.literal() {
            if let syn::Lit::Str(text) = syn::Lit::new(literal) {
                found.push(text.value());
            }
            cursor = after;
        } else if let Some((_, after)) = cursor.token_tree() {
            cursor = after;
        } else {
            break;
        }
    }
}

/// Requirement: what a release puts beside the command line
/// ([`atomos_programs::beside`], the table's `carried` and not the
/// Desktop's) is exactly what the modules can run, the init and the test's
/// layer -- the daemon a test lays and its stand-in for atomos Setup -- a
/// program a module runs that is not declared carried would
/// be missing from the package, and one declared carried that nothing runs
/// would ship as dead weight (archreview, imageprograms finding 1).
/// Technique: two derivations of one set, compared. Oracle: every module's
/// own [`atomos_modulekit::module::Module::programs`].
#[test]
fn the_programs_beside_the_command_line_are_the_modules_and_the_init_and_the_test_layer() {
    let registry = atomos_modules::registry().expect("the modules");
    let run: BTreeSet<&str> = registry
        .programs()
        .into_iter()
        .chain([
            &atomos_programs::INIT,
            &atomos_programs::TESTD,
            &atomos_programs::TEST_SETUP,
        ])
        .map(|program| program.name)
        .collect();
    let beside: BTreeSet<&str> = atomos_programs::beside()
        .into_iter()
        .map(|program| program.name)
        .collect();
    assert_eq!(run, beside);
    // Each once: no two modules run one program.
    assert_eq!(registry.programs().len() + 3, beside.len());
}

/// Requirement: no shipped image carries the test daemon, nor so the one
/// program beside the login daemon that links Linux-PAM (decision 0039 as
/// amended 2027-01-01; REQ-TESTIMAGE-1, the test's layer apart from the
/// image): no module can run it -- a program enters an image's root only
/// as one its modules run (`programs_laid`) or as the Desktop's -- and the
/// Desktop's programs, every application chosen, hold it neither.
/// Technique: partition -- every module's programs, whatever a
/// configuration asks, and the Desktop's. Oracle: every module's own
/// [`atomos_modulekit::module::Module::programs`] and the table of
/// programs.
#[test]
fn no_shipped_image_s_root_takes_the_test_daemon() {
    let registry = atomos_modules::registry().expect("the modules");
    let testd = atomos_programs::TESTD.name;
    let run: Vec<&str> = registry
        .programs()
        .into_iter()
        .map(|program| program.name)
        .collect();
    assert!(!run.contains(&testd), "{run:?}");
    let desktop: Vec<&str> = atomos_programs::desktop()
        .into_iter()
        .map(|program| program.name)
        .collect();
    assert!(!desktop.contains(&testd), "{desktop:?}");
    assert!(
        !atomos_programs::every_image()
            .iter()
            .any(|program| program.name == testd)
    );
    // The login daemon, the other program that links it, is one a module
    // runs: the program of a shipped image that asks PAM.
    assert!(
        desktop.contains(&atomos_programs::LOGIN.name)
            || run.contains(&atomos_programs::LOGIN.name)
    );
}
