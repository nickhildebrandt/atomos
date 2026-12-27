// SPDX-License-Identifier: Apache-2.0

//! A configuration, all the way to a machine that has started.
//!
//! Every other test in this repository asks whether a piece of the build did
//! what it meant to. This one asks the only question an operator has: **does
//! the file this tool produced start a computer.** It is the last link in the
//! chain and the one nothing else can stand in for — a squashfs that unpacks,
//! a PE that objdump likes and an initramfs GNU cpio reads are three true
//! statements that together do not prove a boot.
//!
//! Behind the `qemu` feature, because it boots a machine. The `effect` stage
//! turns it on and reports a skip when the host cannot.

#![cfg(feature = "qemu")]

mod acceptance;
#[expect(
    dead_code,
    reason = "a summary read back alone: the acceptance tests run every command themselves"
)]
mod common;
// The minimum version's boots, a seam of their own (decision 0078).
#[path = "qemu/floor.rs"]
mod floor;
// The version a booted image says, and the root hash its report says, each
// held to its signed UKI (decision 0078, amended 2026-12-23).
#[path = "qemu/versioned.rs"]
mod versioned;
// The pushes of `atomos publish` along a chain, cut off and to the wrong
// machine (decision 0098).
#[path = "qemu/pushed.rs"]
mod pushed;
// The velocity brake on a machine pushed a burst (decision 0097).
#[path = "qemu/braked.rs"]
mod braked;
// A machine's journal shipped to a receiver that refuses it, admits it,
// goes away and comes back (decision 0122).
#[path = "qemu/shipping.rs"]
mod shipping;
// `atomos install` onto a disk of its own, in 512 and 4096-byte sectors,
// and beside another system (decisions 0061, 0133).
#[path = "qemu/installed.rs"]
mod installed;
// atomos Setup's install program: the image it started installed onto the
// disk its settings name, and the disk it runs from refused (roadmap M8.29).
#[path = "qemu/installed_by_setup.rs"]
mod installed_by_setup;
// The SSH host key of a machine whose vault keeps none, sealed to its TPM
// across reboots, another TPM and none (decision 0065).
#[path = "qemu/sealed.rs"]
mod sealed;
// The device signer on a booted machine: the journal's anchor key signed in
// the moment and refused after it, a unit it does not admit refused
// (roadmap M4.69, decision 0065 as amended).
#[path = "qemu/signer.rs"]
mod signer;
// A kernel that panics, read back at the next start, and not once pstore is off (decision 0250).
#[path = "qemu/crashed.rs"]
mod crashed;
// A timer's run missed while the machine was off, made up once at its next
// start (decision 0094's kept place of systemd's timer records).
#[path = "qemu/made_up.rs"]
mod made_up;
// A person's desktop session: its start from power-on (decision 0269), a timer
// waking the suspended machine (0138), sound through a card (0220), no app
// running until it is opened and every app, opened, drawing (M12.1) and its
// time to serve (measurement 0208), the session kept
// when logins fill memory (Q-229), a secret kept from the session bus (0242),
// the pointer moved on a cursor plane without a frame (0289).
#[path = "qemu/desktop_session.rs"]
mod desktop_session;

// The project's SSH host certificates: a machine taken by its certificate,
// re-keyed too, and refused foreign or revoked (decision 0268).
#[path = "qemu/certified.rs"]
mod certified;
// The vault a machine's TPM opens: sealed once at the first start by the
// stand-in for atomos Setup, opened by the keyring at every start after and
// by each version pushed after, the first start writing nothing, and shut
// by another Secure Boot state (decision 0258 as amended 2026-12-23).
#[path = "qemu/vault_sealed.rs"]
mod vault_sealed;
// An encrypted first pool on a machine its TPM opens: one early key,
// derived from the unlock key at every start (Q-399, decision 0258).
#[path = "qemu/early_sealed.rs"]
mod early_sealed;

// The serial line's password agent, asked under its confinement (Q-115).
#[path = "qemu/asked.rs"]
mod asked;

// The hardware harness's rollback trial: a counted boot entry that cannot
// start, counted off and fallen back from by itself (decisions 0263, 0102).
#[path = "qemu/rollback.rs"]
mod rollback;

// Which UKI systemd-boot starts: the one its signed `.osrel` says is the
// latest moment, whatever release built it and whatever its name
// (decisions 0078, 0067).
#[path = "qemu/ranked.rs"]
mod ranked;
// A version on trial named to the boot loader: a counted UKI the one-shot
// names, started by systemd-boot (decision 0061, Q-325).
#[path = "qemu/trial_named.rs"]
mod trial_named;

// The vm target: a disk the installer writes, in each format and sector
// size, started by a hypervisor (decision 0141).
#[path = "qemu/vm_target.rs"]
mod vm_target;
// The system in its slot: a flipped bit repaired, a system hashed by the
// best its processor has, a spoiled system refused, a pushed version started
// and marked good or fallen back from (decisions 0061, 0098; M15.87).
#[path = "qemu/slotted.rs"]
mod slotted;
// What reading the system from its slot costs, a measurement's (measurement
// 0196).
#[path = "qemu/slot_reads.rs"]
mod slot_reads;
// A run's record of the ports its project's tests connected to, read by
// `atomos coverage show` (decision 0277 §9).
#[path = "qemu/covered.rs"]
mod covered;
// A coverage run: a Node.js service's code measured as the project's test
// asks it, and why no coverage was recorded of the others (decision 0277
// §9, roadmap M3.155).
#[path = "qemu/measured.rs"]
mod measured;
// A test's steps, each test in a world of its own, every act settled
// (decision 0277 §3, roadmap M3.152).
#[path = "qemu/stepped.rs"]
mod stepped;

// A machine started with its real-time clock off, stepped once and slewed
// after (decision 0207, amended 2026-12-22).
#[path = "qemu/clocked.rs"]
mod clocked;

// The flagship built twice, one file byte for byte (§13).
#[path = "qemu/reproduced.rs"]
mod reproduced;
// Every example built once from a checkout, a test each (M15.116); and built
// again from its cache, where it was built and from a fresh checkout: no step
// runs (M15.90).
#[path = "qemu/warmed.rs"]
mod warmed;
// A machine something shows on the screen of, tested with a screen (M0.190).
#[path = "qemu/screen.rs"]
mod screen;
// The time a screen's console costs a boot, two arms compared (measurement
// 0349).
#[path = "qemu/screen_console.rs"]
mod screen_console;
// Kiosks touched: a touchpad's gestures heard by a GTK program and a page
// pinched (roadmap M22.425).
#[path = "qemu/touched.rs"]
mod touched;
// Every topology of the protection matrix booted, by construction (Q-494).
#[path = "qemu/protection.rs"]
mod protection;
// An application asked as its people ask it, by a request, a node of its
// JSON answer, its certificate's horizon and its journal (roadmap M3.150).
#[path = "qemu/applied.rs"]
mod applied;
// A person's own suite, run by a machine of the test world alone, its report
// imported case by case (roadmap M3.153).
#[path = "qemu/suited.rs"]
mod suited;

// Two machines of one project, one build of everything they share
// (decision 0318).
#[path = "qemu/carried.rs"]
mod carried;
// Every program a release ships, linked as its crate declares (decisions
// 0039, 0318).
#[path = "qemu/linked.rs"]
mod linked;

// A router that serves its network in a world the test serves.
#[path = "qemu/routed.rs"]
mod routed;
// The same router, its resolvers over TLS refusing it from its first boot
// (rootleak).
#[path = "qemu/cut_off.rs"]
mod cut_off;
// A cluster's member behind somebody else's router, whose pods ask its own
// resolver alone (roadmap M5.245).
#[path = "qemu/pods_asking.rs"]
mod pods_asking;
// The units that ask a cluster's etcd handed each credential of k3s's
// client of it from k3s's file, whatever the machine was handed, and one
// whose file does not exist its default (roadmap M5.244).
#[path = "qemu/uncredentialed.rs"]
mod uncredentialed;
// A unit a claim's breaker stops, held stopped while the claim is asked
// (Q-230, measurement 0392).
#[path = "qemu/held.rs"]
mod held;
// A router whose ruleset does not load brings no card up and answers
// nothing (REQ-FIREWALL-17, REQ-FIREWALL-216).
#[path = "qemu/unloaded.rs"]
mod unloaded;
// The names a router answers of its neighbour, broken from its network
// (round 15, Q-230).
#[path = "qemu/answered.rs"]
mod answered;
// The same router measured in the real world (measurement 0176), behind the
// `real-world` feature.
#[path = "qemu/real_world.rs"]
mod real_world;
// What wakes an idle router's health watch, measured (measurement 0373).
#[path = "qemu/woken.rs"]
mod woken;
// A server behind somebody else's router asks the resolvers it names
// through its own (M3.188).
#[path = "qemu/resolving.rs"]
mod resolving;
// A hub on real ZFS pulls the machine beside it, which restores from it
// (Q-454) -- and carries out a restore order its next image brings across
// its starts (Q-300, M10.43).
#[path = "qemu/backed_up.rs"]
mod backed_up;
// The backup destroys nothing by a clock it cannot trust: a jump inside a
// boot, a clock ten years ahead, a start with no time source (M10.54).
#[path = "qemu/thinned_by_trusted_time.rs"]
mod thinned_by_trusted_time;
// Realtime scheduling, the sound server's alone (decision 0253).
#[path = "qemu/realtime.rs"]
mod realtime;
// The power service on systemd's socket, started at boot and by a call, on a
// desktop session's machine and on a kiosk (decision 0202, roadmap M12.50,
// M12.104).
#[path = "qemu/power.rs"]
mod power;
// The login screen a unit of the system manager beside its compositor,
// answered by that unit alone, ending with it (roadmap M22.366, Q-652).
#[path = "qemu/greeter.rs"]
mod greeter;
// AppArmor's refusals read from the kernel's own records, and a forged one
// named for nothing (roadmap M4.97).
#[path = "qemu/refused.rs"]
mod refused;
// A machine on its pool: encrypted, its OpenZFS signed, rebooted while it
// creates it, a mirror without a member, the journal and a router's kept
// places on it (decisions 0054, 0094; Q-370).
#[path = "qemu/pools.rs"]
mod pools;
// A project's own services: the devices their words open and no other, on
// a running kernel; nothing written but their own places; and what they
// keep through an update (M3.22, Q-193, decision 0094).
#[path = "qemu/natives.rs"]
mod natives;
// The vault a machine opens, from its hypervisor and by a passphrase asked
// on its console (Q-115).
#[path = "qemu/vault_opened.rs"]
mod vault_opened;
// The SSH host key a machine's first boot makes, kept and signed with by
// its agent (Q-128).
#[path = "qemu/host_key.rs"]
mod host_key;
// `atomos test` from the command line: claims answered, files placed, the
// vault copied (Q-144, Q-170, Q-185); and a machine dialling a provider the
// test stands for, booted by itself and by `atomos test` (Q-157).
#[path = "qemu/atomos_test.rs"]
mod atomos_test;
// Every library a shipped program of atomos's needs, provided by the
// base's recipes (roadmap M24.8).
#[path = "qemu/provided.rs"]
mod provided;
// The Management Plane's machine below its floor and on it (Q-513).
#[path = "qemu/plane_floor.rs"]
mod plane_floor;
// systemd's manager asked through atomos's one client of it, each answer
// held to systemd's own tools (D-20261223-0653).
#[path = "qemu/service_manager.rs"]
mod service_manager;
// systemd's credentials a hypervisor or the firmware hands a machine, none
// of them taken (decision 0337).
#[path = "qemu/from_outside.rs"]
mod from_outside;
// atomos on Ubuntu 26.04 LTS: its AppArmor profile lends the user namespace
// to atomos's sandbox and to no code a person brings into it (REQ-SEC-11).
#[path = "qemu/ubuntu.rs"]
mod ubuntu;
// New hardware at a locked desktop: a keyboard and sticks plugged in
// before power-on, while locked and once unlocked, the admission service's
// confinement broken from inside its unit, and its end (decision 0310).
#[path = "qemu/admitted.rs"]
mod admitted;
// The accounts a running machine's programs find, asked of systemd's user
// database as `userdbctl` asks it (decision 0317).
#[path = "qemu/user_database.rs"]
mod user_database;
// The hardware's rules on a real guest: a virtual machine judged one, with
// no finding only its host can have (D-20261224-0220).
#[path = "qemu/judged.rs"]
mod judged;
// A person's numbers, their entry's alone: a person added whose name leads
// to another's id, written apart, and the first one's files still theirs
// (Q-125, amended 2026-12-24).
#[path = "qemu/ids_kept.rs"]
mod ids_kept;

use std::path::Path;

use atomos_config::requirements::{
    FEEDS, INGRESS, INGRESS_ATTACHED, INGRESS_CLIENTS, JOURNAL, KEA, KEYRING, LEASE_NAMES,
    Measured, NFTABLES, THE_REST, UPDATER,
};
use atomos_hardware::level::BASELINE;
use atomos_journal::message::KEYRING_PERIODS;
use atomos_qemu::machine::{self, Card, Display, Handed, Processor};
use atomos_testkit::qemu::{
    self, Machine, booted_from, card, credential, described, enclosing, plain, user_network,
    workspace,
};
use atomos_testkit::served::Served;
use atomos_testkit::timeout::Timeout;

use acceptance::atomos_test::{
    FIREWALL_ANSWERS, THE_FLAGSHIP_ATTACKS, THE_FLAGSHIP_BREAKS, atomos_test_command,
    atomos_test_run, atomos_test_told, broken_and_mended, columns, every_report,
    held_through_a_degraded_link, held_when_first_told, left_unbroken, not_asked,
    only_the_flagship_s_attacks_not_asked, release_tier, reported_alike,
    the_prober_held_its_own_claims,
};
use acceptance::booted::{
    beside_its_own, claim_held, every_claim_it_makes_about_itself, hashed_by, it_handed_over,
    left_out_of, nothing_failed_to_start, nothing_failed_to_start_but, pool_disks, pool_listed,
    reported, reported_at, tail, the_boot_waits_for_no_card, the_system_came_up,
};
use acceptance::building::{
    PinnedDownload, SIGNED_CONFIGURATION, Starting, after_sealing, around, build_from,
    build_the_image, built, built_answering, built_for, enrolled_firmware, flagship_bound,
    flagship_sealed, listed_on, on_what_it_needs, output, pinned_in_its_project, shipped,
    signed_as_built, signing_keys, started_from, wire,
};
use acceptance::kept::{host_keys_at, kept_in_its_project, vault_secret, with_ssh_forwarded};
use acceptance::kiosk::{
    ELSEWHERE, IN_ITS_LANGUAGE, ON_ITS_KEYBOARD, PAGE, REFUSED_A_DEVICE, SECURE, Secure,
    it_goes_only_where_it_may, kiosk_configuration, nothing_of_it_is_an_x_server, on_the_screen,
};
use acceptance::kiosk_world::{
    self, OfTheTest, built_beside_its_world, sent_to_the_host_alone, the_world_standing,
};
use acceptance::login::{
    a_machine_of_its_project_to_log_in_to, a_machine_to_log_in_to, client_options, handed_as,
    logged_in, logged_in_as, moved_by_sftp,
};
use acceptance::manual::every_page_followed;
use acceptance::prober::{
    GATEWAY_WIRES, gateway_with_wireguard, handed_to_the_prober, standing,
    the_prober_asked_every_one, the_prober_built, the_prober_goes_without_the_package_tooling,
};
use acceptance::projects::{
    APART, BEHIND, CLUSTER, LINKED, LINKED_UPLINKS, NEIGHBOURS, SAMPLED, UPLINKS, UPLINKS_CLAIMS,
    with_a_test_of_its_own, with_its_vault, with_its_vault_one_named_again,
};
use acceptance::rights::{
    RETIRED_PRINCIPAL, admitted_to_diagnose, refused_by_key, refused_through_a_relay,
};
use acceptance::shares::{every_part_held_within_its_share, its_uki};
use acceptance::slots::{on_the_esp, said_whole};
use acceptance::threats::{refused_and_let_through, step_taken};
use acceptance::vaulted::{PASSPHRASE, RADIO_CONFIGURATION, admitted, atomos_stored, atomos_typed};
use acceptance::vm::{changed_in_its_project, root_logs_in};
use common::administrator::acknowledging;
use common::fixtures::{ON_A_POOL, edited, kept_on_a_pool};

/// The parts the gateway the prober asks runs, each of which its readout
/// judges. No push, as on the vaulted machine (`vault_opened`): nobody
/// pushes it a version, and a push is judged where one is made.
const GATEWAY: &[Measured] = &[
    THE_REST,
    atomos_config::requirements::UNBOUND,
    KEA,
    LEASE_NAMES,
    NFTABLES,
    INGRESS,
    INGRESS_ATTACHED,
    INGRESS_CLIENTS,
    FEEDS,
    JOURNAL,
    KEYRING,
    UPDATER,
];

#[test]
fn a_configuration_s_recipes_alone_are_said_of_a_cache_that_holds_them() {
    acceptance::recipes::said_of_a_cache_that_holds_them(&workspace());
}

#[test]
fn a_configuration_becomes_a_machine_that_starts() {
    starts_holding_every_claim_it_can_unbound(&workspace(), Processor::Newest);
}

#[test]
fn a_configuration_becomes_a_machine_that_starts_on_the_oldest_processor_atomos_supports() {
    // Decision 0301: the oldest processor of the baseline with AES-NI --
    // QEMU's Haswell for x86-64-v3, without AVX-512, the SHA extensions or
    // VAES -- boots the image every program of which atomos compiled, and
    // every claim holds there that the image, built without its settings,
    // can hold ([`UNBOUND`]): what a library chooses at start for those
    // takes its fallback, and an AVX-512 instruction outside such a choice
    // would fault in it.
    starts_holding_every_claim_it_can_unbound(
        &workspace(),
        Processor::Model(BASELINE.oldest_model()),
    );
}

/// What the gateway built without its settings shows alone, judged by
/// name besides every claim it holds: its pool, its journal on it, and its
/// vault opened by its TPM.
const BUILT_WITHOUT_ITS_SETTINGS: &[&str] = &[
    "storage:imported/system",
    "storage:disks/system",
    "storage:integrity/system",
    "storage:reserved/system",
    "storage:mounted/srv",
    "storage:owned/srv",
    "storage:owned/var/log/journal",
    "journal:dataset",
    "journal:boot_kept",
    "vault:opened_by/tpm",
    "vault:held_open/tpm",
    "vault:sealed_in_full/tpm",
];

/// Why a network's own claim cannot hold on the gateway built without its
/// settings: the network is bound to no socket, its installer's to bind
/// (Q-052, Q-119), and the image carries no profile of it.
const NO_PROFILE: &str = "bound to no socket, the installer's to bind (Q-052, Q-119): no profile";

/// Why what is served on a network, or reached through it, cannot: no
/// profile brings the network up, so there is no device of it.
const NO_DEVICE: &str = "no profile brings the network up: no device to attach to, serve or ask on";

/// Why what asks the world past the way out cannot: only `external` reaches
/// it, which is bound to nothing.
const NO_WORLD: &str = "the world past the way out, which only the unbound `external` reaches";

/// Why the clock's claims, and those of what waits for it, cannot: only a
/// server past the way out sets it, and the updater's writer waits for it at
/// every start -- `updates:units` two minutes -- its raise holding its
/// privilege meanwhile; and the raise of the minimum, which waits five
/// minutes for it and is then skipped, so that both halves of the minimum
/// stay what the boot read, the epoch's day, and their claims wait those
/// five minutes for it before they fail.
const NO_CLOCK: &str = "no server sets the clock, which the updater's units wait for";

/// The claims of the gateway built without its settings that it cannot
/// hold, each with why, left out of what its daemon asks: every other claim
/// it makes is judged -- the three that say its clock is unset asked and
/// held untrue ([`UNSET_WITHOUT_ITS_NETWORKS`]). Measured 2026-12-23: each
/// failed at every second start, and the daemon waited 195 s for them -- the
/// settling window, and `updates:units` two minutes for the clock. Where its
/// networks are bound and its world stands around it, `atomos test` judges
/// them
/// (`the_flagship_bound_by_atomos_test_holds_every_claim`).
const UNBOUND: &[(&str, &str)] = &[
    ("networks:configured/private", NO_PROFILE),
    ("networks:configured/admin", NO_PROFILE),
    ("networks:configured/external", NO_PROFILE),
    ("networks:address/private", NO_PROFILE),
    ("networks:address/admin", NO_PROFILE),
    ("networks:address/external", NO_PROFILE),
    ("networks:vlan/private", NO_PROFILE),
    ("networks:vlan/admin", NO_PROFILE),
    ("networks:pppoe_authentication/external", NO_PROFILE),
    ("networks:pppoe_keepalive/external", NO_PROFILE),
    ("networks:pppoe_secret_not_in_image/external", NO_PROFILE),
    ("networks:pppoe_user/external", NO_PROFILE),
    ("networks:pppoe_weak_methods_refused/external", NO_PROFILE),
    ("networks:secret_from_vault/external", NO_PROFILE),
    (
        "networks:pppoe_dials_with_its_password/external",
        NO_PROFILE,
    ),
    ("vault:known_to_networkmanager", NO_PROFILE),
    ("networks:up/private", NO_DEVICE),
    ("networks:up/admin", NO_DEVICE),
    ("networks:pppoe_session/external", NO_DEVICE),
    ("networks:way_out/external", NO_DEVICE),
    ("ingress:attached/private", NO_DEVICE),
    ("ingress:attached/admin", NO_DEVICE),
    ("ingress:judged/private", NO_DEVICE),
    ("ingress:judged/admin", NO_DEVICE),
    ("ingress:dhcp_held_back/private", NO_DEVICE),
    ("ingress:late_port/private", NO_DEVICE),
    ("ingress:vlan_remade/private", NO_DEVICE),
    ("hardening:running/atomos-kea@private.service", NO_DEVICE),
    ("time:answers/private", NO_DEVICE),
    ("time:answers/admin", NO_DEVICE),
    ("dns:reaches/", NO_WORLD),
    ("dns:refuses_rebinding", NO_WORLD),
    ("dns:answers_for_the_world", NO_WORLD),
    ("dns:validates", NO_WORLD),
    ("dns:refuses_forgeries", NO_WORLD),
    ("dns:explains_refusals", NO_WORLD),
    ("dns:threats/feodo", NO_WORLD),
    ("dns:threats/feodo/version", NO_WORLD),
    ("firewall:blocked/drop", NO_WORLD),
    ("firewall:blocked/feodo", NO_WORLD),
    ("updates:floor", NO_CLOCK),
    ("updates:recorded", NO_CLOCK),
    ("updates:writer_unreached", NO_CLOCK),
    ("updates:writer_alone", NO_CLOCK),
    ("updates:writer_dev_read_only", NO_CLOCK),
    ("ingress:privilege_unheld", NO_CLOCK),
];

/// That the gateway built without its settings answered, in what its daemon
/// `answered` at the start after the sealing, as such a machine does, `asked` claims asked of it:
/// each of [`BUILT_WITHOUT_ITS_SETTINGS`] `ok`, none of [`UNBOUND`] asked,
/// and each of [`UNSET_WITHOUT_ITS_NETWORKS`] failed.
fn answered_as_built_without_its_settings(answered: &atomos_testkit::qemu::Answered, asked: usize) {
    for claim in BUILT_WITHOUT_ITS_SETTINGS {
        assert!(
            reported(answered)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(answered)
        );
    }
    // Every claim asked holds but the three told failing -- more than half
    // of them answered `ok`, the rest those only the prober or the
    // installer answers -- and none left out was asked: the credential
    // reached the daemon, which otherwise waits 195 s for what cannot hold.
    every_claim_it_makes_about_itself(answered, &UNSET_WITHOUT_ITS_NETWORKS, asked / 2);
    let unasked: Vec<String> = answered
        .lines()
        .filter_map(atomos_test_world::answer::Answer::read)
        .filter(|answer| {
            UNBOUND
                .iter()
                .any(|(name, _)| atomos_test_world::selection::names(name, &answer.id))
        })
        .map(|answer| answer.id)
        .collect();
    assert!(
        unasked.is_empty(),
        "claims left out were asked: {unasked:?}"
    );
    // Nothing failed to start at either start: the one the stand-in sealed
    // in, whose reboot may come while the pool is created, and the one
    // after -- but the instances its untrue claims were asked in, which
    // fail as their report, at whichever start its daemon answered them.
    for (claim, why) in UNSET_WITHOUT_ITS_NETWORKS {
        assert!(
            reported(answered)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD failed {claim} "))),
            "{claim} is not untrue, where {why}:\n{}",
            tail(answered)
        );
    }
}

/// The gateway's configuration, built in `at`, installed on its disks and
/// started on a machine of `processor`: it hands over, creates its pool and
/// holds every claim it makes but those it cannot built without its
/// settings ([`UNBOUND`]), which its daemon never asks.
fn starts_holding_every_claim_it_can_unbound(at: &Path, processor: Processor) {
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    signing_keys(&at.join("keys"));
    let image = build_the_image(at);
    assert_eq!(&image[..2], b"MZ", "what came out is a PE image");

    // On a disk around it, as an installation's: and Q-370, the gateway's
    // pool `system` is two disks, which the installer marks as its members --
    // stood in for here -- and the machine creates the pool on them at its
    // first start.
    let members = pool_disks(at, "system", 2);
    let disk = at.join("gateway.qcow2");
    around(
        &disk,
        &image,
        pool_listed("system", 2).as_bytes(),
        Starting::Built(&output(at, "efi")),
    );
    // Its vault opened by its TPM (decision 0258): handed what the test's
    // stand-in for atomos Setup seals at the first start, which starts the
    // machine again.
    // Of its claims, those it cannot hold built without its settings left
    // out ([`UNBOUND`]), each with why; every other asked and judged.
    let left_out = at.join("left-out.credential");
    let asked = left_out_of(&image, UNBOUND, &left_out);
    let description = machine::Machine {
        processor,
        disks: beside_its_own(&disk, (&members, atomos_qemu::machine::BLOCK)),
        credentials: [flagship_sealed(at), machine::Credential::File(left_out)]
            .into_iter()
            .chain(atomos_testkit::qemu::failing(
                &UNSET_WITHOUT_ITS_NETWORKS.map(|(claim, _)| claim),
            ))
            .collect(),
        // Its daemon's line, which its answers come back on.
        ports: vec![qemu::asked(at)],
        ..described(at)
    };
    let machine = Machine::start(&enrolled_firmware(&at.join("keys"), at), at, &description);
    // Long enough for firmware to read a hundred and eighty megabytes off an
    // emulated disk and for systemd to finish, twice -- the start the
    // stand-in seals in, and the one after; short enough that a hang is a
    // failed test rather than a stopped pipeline.
    //
    // Without the terminal's own half of it: a boot is coloured, and a test
    // asserting on a sentence with escape sequences in the middle of it is a
    // test about a terminal. Its daemon's answers on its own line: the
    // start after the one the stand-in sealed in is its daemon's first,
    // by index -- the stand-in runs before `sysinit.target` and its success
    // starts the reboot, which ends every start still queued behind it,
    // the daemon's among them (it starts after `multi-user.target`), so the
    // sealing start's daemon never begins, and nothing it could have said is
    // read as the start after's.
    said_whole(
        &machine,
        atomos_test_image::fitting::SETUP_SEALED,
        Timeout::Boot,
    );
    let answered = &reported_at(&machine, 0, Timeout::Scenario);
    let _ = machine.waiting_for("the start after the sealing", Timeout::Boot, |said| {
        after_sealing(&plain(said)).contains("Reached target multi-user.target")
    });
    let every_answer = machine.answered();
    let started = plain(&machine.said());
    let said = after_sealing(&started);
    // The claims below are read from the daemon's own line alone, its
    // first start's round whole to its summary (`reported_at`), never from
    // the console, where its journal is said among the kernel's and
    // systemd's lines.

    it_handed_over(said);
    the_system_came_up(said);
    // Its system hashed by the processor's own instructions (roadmap
    // M15.87): the host's, as KVM gives them, or its model's.
    hashed_by(said, &description);
    // At its first start, the one the stand-in sealed in.
    assert!(
        started.contains("creating the pool system on mirror "),
        "the pool was not created on its two disks:\n{}",
        tail(&started)
    );
    // Handed its own passphrase as a file's path alone, and built with the
    // project's typed: neither, nor the ISP's password, said on its
    // console.
    let own = vault_secret(&at.join("office"), "machines/gw01/passphrase");
    assert!(
        ![own.as_str(), PASSPHRASE, "the ISP's password"]
            .iter()
            .any(|secret| started.contains(secret)),
        "a secret was said on the console"
    );
    answered_as_built_without_its_settings(answered, asked);
    // The networks no profile brings up have no card on this machine: what
    // is bound to one is not started with it ([`NO_DEVICE`]).
    let lacking: Vec<&str> = UNBOUND
        .iter()
        .filter(|(_, why)| *why == NO_DEVICE)
        .filter_map(|(claim, _)| claim.strip_prefix("networks:up/"))
        .collect();
    assert_eq!(lacking, ["private", "admin"]);
    nothing_failed_to_start_but(
        &started,
        &every_answer,
        &UNSET_WITHOUT_ITS_NETWORKS,
        &lacking,
    );
    // And the boot after the sealing waited for neither card.
    the_boot_waits_for_no_card(said, &lacking);
    the_raise_the_clock_holds_back_is_said(&machine);
    // Its writer's claim asks the time service first, over its interface,
    // whether the clock is synchronised, and fails at once where it does not
    // say so, the writer never started: it would hear the same, and its
    // start waits behind the raise's five minutes for the clock (roadmap
    // M9.95, asked by the coordinator on 2026-12-26). That a writer refuses a push while the clock is not set
    // is `atomos-update/tests/pushed.rs`'s (`UNSET_CLOCK`).
    let writer_clock = reported(answered)
        .into_iter()
        .find(|line| line.starts_with("TESTD failed updates:writer_clock "))
        .unwrap_or_else(|| panic!("updates:writer_clock not answered:\n{}", tail(answered)));
    assert!(
        writer_clock.contains(
            "the time service does not say that the clock is synchronised, so the writer, which \
             starts after"
        ),
        "{writer_clock}"
    );
    // Its journal handed out as it was written, which a failed run keeps:
    // the second start's. The first, the stand-in's, starts again before
    // its file systems are mounted, before the journal is readable by its
    // group, and is on its console alone.
    its_journal_came_out_of_every_start(at, 1);
}

/// What the minimum's raise says after its pass skipped for the clock,
/// [`atomos_update::floor::Outstanding`]: the start of the sentence, and the
/// minimum it names.
const OUTSTANDING: &str =
    " is marked good, and this machine's TPM still holds a minimum version of ";

/// That a machine whose clock was set from its start, by what it `said`,
/// never said the raise of its minimum outstanding: the judge after the
/// raise's pass reads the clock the kernel keeps, and a raise that ran
/// leaves nothing to say (the brief raiseunsaid, "clock from the start:
/// never said"; the review of 2026-12-26, 2).
fn never_said_outstanding(said: &str) {
    assert!(
        !said.contains(OUTSTANDING),
        "the raise of the minimum said outstanding with the clock set:\n{}",
        said.lines()
            .filter(|line| line.contains(OUTSTANDING))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// That `machine` -- the gateway built without its settings, whose clock
/// no server sets -- says, once its raise's wait for the clock ran out
/// after the sealing's start, that the minimum version is not raised: the
/// minimum its TPM's counter was first counted to, the epoch's day,
/// unchanged, said with why and what raises it (the brief raiseunsaid).
fn the_raise_the_clock_holds_back_is_said(machine: &Machine) {
    let first = atomos_update::floor::day(atomos_image::floor::Floor { count: 1 });
    let unraised = format!("{OUTSTANDING}{first}, not yet raised to ");
    // The raise starts once the boot completed and waits five minutes for
    // the clock; the daemon's round may end before it does.
    let said = plain(&machine.waiting_for(
        &format!("{unraised:?} after the sealing"),
        Timeout::Scenario,
        |said| after_sealing(&plain(said)).contains(&unraised),
    ));
    let later = after_sealing(&said);
    let line = later
        .lines()
        .find(|line| line.contains(&unraised))
        .unwrap_or_else(|| panic!("{unraised} unsaid:\n{}", tail(later)));
    assert!(
        line.contains(
            ": the clock is not synchronised by a source that proved who it is \
             (`atomos-time status` says why), and the minimum is raised as soon as it is"
        ),
        "{line}"
    );
}

/// The journal the machine of the workspace `at` wrote on its port
/// (docs/boot/testd.md, "Its journal, as it is written"): in journald's
/// export format, the entries of `starts` boots each its own -- those that
/// reached their file systems --, every one with the fields the console's
/// forwarded lines leave out, and the unit that writes it started by the
/// port's appearance. Oracle: the export
/// format's text fields, `NAME=value` a line, and the entry systemd writes
/// as it starts a unit, `UNIT=` its name.
fn its_journal_came_out_of_every_start(at: &Path, starts: usize) {
    let path = at.join(atomos_testkit::qemu::JOURNAL);
    let written = std::fs::read(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    let written = String::from_utf8_lossy(&written);
    let mut boots: Vec<&str> = written
        .lines()
        .filter_map(|line| line.strip_prefix("_BOOT_ID="))
        .collect();
    boots.sort_unstable();
    boots.dedup();
    assert_eq!(
        boots.len(),
        starts,
        "the journal holds the entries of {} start(s): {boots:?}",
        boots.len()
    );
    for field in [
        "__CURSOR=",
        "_PID=",
        "_SYSTEMD_UNIT=atomos-testd.service",
        "UNIT=atomos-test-journal.service",
    ] {
        assert!(
            written.lines().any(|line| line.starts_with(field)),
            "no entry with {field} in {}",
            path.display()
        );
    }
}

/// What the gateway built without its settings claims untrue: no network
/// of it bound, it reaches no time server, so its clock is never set --
/// the service says so, the updater's units wait for it in vain, and its
/// writer hears so of the kernel; and the waiter of the target that would
/// start the raise of the minimum never ends well, so the target is never
/// reached.
const UNSET_WITHOUT_ITS_NETWORKS: [(&str, &str); 4] = [
    (
        "time:synchronised",
        "no network of it is bound, and it reaches no time server",
    ),
    (
        "time:synchronised_target",
        "no server sets the clock, so the waiter that reaches the target never ends well",
    ),
    (
        "updates:units",
        "the updater's units wait for a clock no server it reaches sets",
    ),
    (
        "updates:writer_clock",
        "its writer hears that the clock is not set",
    ),
];

// --- a kiosk ------------------------------------------------------------------

#[test]
fn a_kiosk_starts_from_its_disk_into_the_page_it_shows() {
    // The kiosk example end to end, an installed machine as every one is
    // (decision 0063): the configuration becomes a UKI signed with the
    // project's db key and its system in a slot, on a disk; a PC with a TPM
    // and a screen, on firmware that enrols the key, starts it under Secure
    // Boot, answers its own claims, and shows its page on its screen, in its
    // language and typed on its keyboard (Q-109). What it asks of the world
    // beyond its office -- its address, its names, its clock over NTS -- a
    // world the test serves answers (`acceptance::kiosk_world`); the pages
    // it shows are the test's host's, on its intranet, where it sends to
    // nothing else.
    let workspace = workspace();
    let (at, world_at) = (workspace.directory("kiosk"), workspace.directory("world"));
    // Three origins: the page's, one it may go to, and one it may not (Q-113).
    let served_from = at.join("served");
    let allowed_from = at.join("allowed");
    let refused_from = at.join("refused");
    for directory in [&served_from, &allowed_from, &refused_from] {
        std::fs::create_dir_all(directory).expect("a directory to serve");
    }
    let allowed = Served::start(&allowed_from);
    let refused = Served::start(&refused_from);
    let secure_from = at.join("secure");
    std::fs::create_dir_all(&secure_from).expect("a directory to serve");
    std::fs::write(secure_from.join("secure.html"), SECURE).expect("the page past the warning");
    let secure = Secure::start(&secure_from, &at);
    std::fs::write(
        served_from.join("kiosk.html"),
        PAGE.replace("ALLOWED", &allowed.url("elsewhere.html")),
    )
    .expect("the page");
    std::fs::write(
        allowed_from.join("elsewhere.html"),
        ELSEWHERE
            .replace("REFUSED", &refused.url("refused.html"))
            .replace("SECURE", &format!("{}/secure.html", secure.origin())),
    )
    .expect("the page it may go to");
    std::fs::write(refused_from.join("refused.html"), PAGE).expect("the page it may not");
    let served = Served::start(&served_from);

    let configuration = kiosk_configuration(
        &at,
        &served.url("kiosk.html"),
        &allowed.url("elsewhere.html"),
        &secure.origin(),
    );

    // Bound to its two cards, whose wiring is known when it is built
    // (Q-052).
    let image = built_beside_its_world(&world_at, || {
        built_for(
            &at,
            configuration.to_str().expect("a path that is text"),
            &kiosk_world::settings(),
        )
    });
    assert_eq!(&image[..2], b"MZ", "what came out is a PE image");
    nothing_of_it_is_an_x_server(&at);

    let disk = at.join("kiosk.qcow2");
    around(&disk, &image, &[], Starting::Built(&output(&at, "efi")));
    let _world = the_world_standing(&world_at, &configuration);
    let machine = kiosk_world::the_kiosk_started(
        (&at, &world_at),
        &disk,
        Display::for_screen(true),
        user_network(),
    );
    // Its claims told before anything is asked of its page: one of them
    // stops the kiosk's session and starts it anew. Its one start's, every
    // answer its summary counts read from its daemon's line; systemd reached
    // its target before the daemon, which starts after it, answered.
    let _told = machine.claims_told();
    let answered = reported_at(&machine, 0, Timeout::Boot);
    let said = plain(&machine.until(&["Reached target multi-user.target"], Timeout::Boot));
    it_handed_over(&said);

    // systemd greets with the system's name, atomos's (M24.56); the
    // display's description is the machine's name for a person.
    let welcome = format!("Welcome to atomos {}!", atomos_version::VERSION);
    for what in [
        "Secure boot enabled",
        welcome.as_str(),
        "Hostname set to <kiosk01>",
    ] {
        assert!(said.contains(what), "{what:?} is missing:\n{}", tail(&said));
    }
    let failures: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("Failed to start") && !line.contains("atomos-testd"))
        .collect();
    assert!(
        failures.is_empty(),
        "something failed to start: {failures:?}"
    );
    every_claim_it_makes_about_itself(&answered, &[], 40);

    // The page on the screen, in the machine's language.
    on_the_screen(&machine, IN_ITS_LANGUAGE, "the page, in German", &said);
    assert!(served.fetched("kiosk.html") >= 1, "the page was fetched");
    // And the machine's keyboard: where a US keyboard has `y`, a German one
    // has `z`, and the page turns green only for that.
    machine.press(&["y"]).expect("a key pressed");
    on_the_screen(
        &machine,
        ON_ITS_KEYBOARD,
        "a `z` typed on a German keyboard",
        &said,
    );
    // A page that asks for a device puts nothing in front of whoever walks
    // past: every kind it can ask for, refused there and then.
    machine.press(&["u"]).expect("a key pressed");
    on_the_screen(
        &machine,
        REFUSED_A_DEVICE,
        "every device the page asked for, refused without a chooser",
        &said,
    );
    it_goes_only_where_it_may(&machine, &allowed, &refused, &said);
    sent_to_the_host_alone(
        &at,
        OfTheTest {
            served: &[served.port(), allowed.port(), refused.port(), secure.port()],
            forwarded: &[],
        },
    );
}

/// Verifies: REQ-PERM-171. Technique: differential. Oracle: reference.
///
/// logind's state is read in atomos-peer alone, exactly as sd-login reads
/// it, so that a caller's session, class, seat and the person in front are
/// what logind itself says (makeshift B3-29; decision 0216 as amended
/// 2026-12-23): the kiosk's session on the seat, root's session over SSH
/// and a lingering account, compared with logind's own interface
/// (`org.freedesktop.login1`, through `loginctl`) on the systemd the image
/// builds.
#[test]
fn atomos_peer_reads_logind_s_sessions_and_people_as_logind_itself_answers() {
    let at = workspace();
    let kiosk = acceptance::session_scope::a_kiosk_to_log_in_to(&at);
    let (sessions, people) = acceptance::session_scope::logind_read_both_ways(&kiosk);
    // The kiosk's session, root's and the lingering account's manager's at
    // least; each person read.
    assert!(sessions >= 2, "{sessions} sessions compared");
    assert_eq!(people, 3);
}

#[test]
fn a_kiosk_shows_its_one_program_full_screen_and_lets_nobody_out() {
    // The atomos Desktop's kiosk profile (M22.15; the owner, 2026-12-22):
    // the minimal image -- the desktop's compositor alone, one program, what
    // both run on -- started from its disk with a screen. It shows the
    // program from edge to edge with nothing of the shell running and no
    // socket another client could reach the screen by; no chord that leaves
    // a desktop leaves it; the administrator's chord, refused by logind until
    // atomos's authority answers, leaves the screen alone; the program killed comes back, started again by its unit;
    // the program, an account of its own in a PID namespace of its own,
    // can neither stop the compositor nor end its session; the compositor
    // killed comes back with its program, and so does a compositor stopped,
    // by systemd's watchdog; the workload killed whole, the session comes
    // back and the console's holder is the same run and process throughout;
    // and the screen blanks when it is told to and
    // wakes to a key. How long
    // its first frame took, from the kernel's start and from power-on, and
    // how large the image is, said for the report. What it asks of the
    // world beyond its office a world the test serves answers
    // (`acceptance::kiosk_world`); root reads it on its intranet, where it
    // sends to the test's host alone.
    use acceptance::kiosk_session::{
        a_compositor_killed_comes_back, a_kiosk_of_one_program, a_program_killed_comes_back,
        a_stalled_compositor_comes_back, first_frame, it_came_up, it_sent_to_the_host_alone,
        no_key_leads_out, nothing_but_the_program, reachable, running,
        the_administrator_s_refused_key_leaves_the_screen_alone,
        the_program_cannot_reach_the_compositor, the_program_fills_the_screen,
        the_screen_blanks_and_wakes, the_workload_killed_leaves_the_holder,
    };
    let workspace = workspace();
    let powered_on = a_kiosk_of_one_program(&workspace);
    let (kernel, power) = first_frame(&powered_on);
    println!(
        "the program's first frame: {kernel:?} after the kernel started, {power:?} after \
       power-on"
    );
    let kiosk = powered_on.session();
    reachable(&kiosk);
    it_came_up(&kiosk);
    the_program_fills_the_screen(&kiosk, "the kiosk as it starts");
    let now = running(&kiosk);
    assert_eq!(now.console, "tty1", "{now:?}");
    nothing_but_the_program(&kiosk, &now);
    no_key_leads_out(&kiosk, &now);
    the_administrator_s_refused_key_leaves_the_screen_alone(&kiosk, &now);
    a_program_killed_comes_back(&kiosk, &now);
    let now = running(&kiosk);
    the_program_cannot_reach_the_compositor(&kiosk, &now);
    let now = a_compositor_killed_comes_back(&kiosk, &now);
    let now = a_stalled_compositor_comes_back(&kiosk, &now);
    let now = the_workload_killed_leaves_the_holder(&kiosk, &now);
    the_screen_blanks_and_wakes(&kiosk, &now);
    it_sent_to_the_host_alone(&kiosk);
}

#[test]
fn a_kiosk_s_page_holds_what_its_seat_session_may_and_meets_its_bound() {
    // Q-229 on a kiosk (measurement 0193, amended 2026-12-24): a kiosk is a
    // seat session as a desktop session is, with one memory model for both.
    // The browser runs in its own unit in the kiosk's account's slice under
    // `user.slice` (D-20261223-0720-3); a page that holds more than a
    // quarter of the memory -- what every login of a machine without a seat
    // session holds together at most -- holds it, nothing is killed, and it
    // answers a key; and a page that holds without end is killed at
    // the seat session's bound, among the browser's processes alone, the
    // compositor and every service that must survive untouched -- and every
    // claim of the machine holds again. The kiosk in a world the test
    // serves, on its intranet the test's own alone (`acceptance::kiosk_world`).
    use acceptance::kiosk_memory::{
        a_kiosk_of_a_heavy_page, a_page_that_grows_without_end_meets_the_seat_session_s_bound,
        it_sent_to_its_page_and_the_host_alone, the_page_holds_more_than_a_quarter_and_answers,
        the_page_runs_in_its_account_s_slice,
    };
    let workspace = workspace();
    let mut page = a_kiosk_of_a_heavy_page(&workspace);
    let answered = reported_at(&page.kiosk.machine, 0, Timeout::Boot);
    it_handed_over(&plain(&page.kiosk.machine.said()));
    for claim in [
        "memory:logins/bounded",
        "memory:logins/swap",
        "memory:logins/protected",
        "memory:services/guaranteed",
        "memory:services/survivors",
        "memory:seat/kiosk",
    ] {
        assert!(
            reported(&answered)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&answered)
        );
    }
    every_claim_it_makes_about_itself(&answered, &[], 40);
    the_page_runs_in_its_account_s_slice(&page);
    the_page_holds_more_than_a_quarter_and_answers(&page);
    a_page_that_grows_without_end_meets_the_seat_session_s_bound(&page);
    let again = page.kiosk.machine.ask_again(Timeout::Scenario);
    every_claim_it_makes_about_itself(&again, &[], 40);
    it_sent_to_its_page_and_the_host_alone(&page);
}

#[test]
fn a_session_s_processes_live_in_logind_s_scope() {
    // DQ-3: a system service with `User=` and `PAMName=` -- the kiosk, whose
    // `pam_systemd` opens a logind session for it. Where its processes live
    // in the cgroup tree, what logind records of the session, and whether
    // its own user may make a cgroup below the session's scope: read from
    // the booted kiosk and printed, logind's records and the scope's
    // processes copied beside it. The kiosk in a world the test serves, on
    // its intranet the test's own alone (`acceptance::kiosk_world`).
    let at = workspace();
    let readout = acceptance::session_scope::read_out(&at);
    assert!(
        readout.join("main-pid").is_file(),
        "nothing was recorded in {}",
        readout.display()
    );
    // The matcher, judged against the real session's records rather than
    // against identities a test made up: atomos-peer's session judging, as
    // the login daemon asks it.
    let roots = atomos_peer::Roots {
        groups: readout.join("sys/fs/cgroup"),
        users: readout.join("run/systemd/users"),
        sessions: readout.join("run/systemd/sessions"),
    };
    let number = |name: &str| -> u32 {
        std::fs::read_to_string(readout.join(name))
            .expect("recorded")
            .trim()
            .parse()
            .expect("a number")
    };
    let (leader, other, uid) = (number("main-pid"), number("other-pid"), number("uid"));
    let kiosk = atomos_peer::SessionKind {
        class: "user",
        service: "atomos-kiosk",
    };
    // The unit's main process is its session's leader, every other process
    // of the scope is not; another person's view finds neither.
    let found = atomos_peer::judged_session_process(uid, leader, &roots, kiosk)
        .expect("the leader in its session");
    assert!(found.leader, "{found:?}");
    let started = atomos_peer::judged_session_process(uid, other, &roots, kiosk)
        .expect("a process of the session");
    assert!(!started.leader, "{started:?}");
    assert!(matches!(
        atomos_peer::judged_session_process(uid + 1, leader, &roots, kiosk),
        Err(atomos_peer::Refusal::Sessionless { .. })
    ));
    // The scope is not delegated: the session's user may make no group of
    // its own below it -- refused as root's namespace shows the hierarchy,
    // read-only in the unit's -- so a role can never be told apart by a
    // group of its own, only by being the session's leader.
    let recorded = |name: &str| std::fs::read_to_string(readout.join(name)).expect("recorded");
    assert_eq!(recorded("delegate"), "no");
    let in_root = recorded("mkdir-root-namespace");
    assert!(
        in_root.contains("Permission denied") && !in_root.contains("(exit 0)"),
        "{in_root}"
    );
    let in_unit = recorded("mkdir-unit-namespace");
    assert!(
        in_unit.contains("Read-only file system") && !in_unit.contains("(exit 0)"),
        "{in_unit}"
    );
    // The login daemon answers no kiosk: the session whose leader it
    // answers is the desktop's, by class and PAM service.
    assert!(matches!(
        atomos_peer::judged_process(
            uid,
            leader,
            &roots,
            &atomos_login::caller::rules(0, &atomos_login::caller::greeter_unit())
        ),
        Err(atomos_peer::Refusal::Unadmitted { .. })
    ));
}

#[test]
fn a_login_is_greeted_by_the_message_of_the_day_the_image_holds_and_by_nothing_before_it() {
    // M4.148 (the owner, D-20261223-0745: no shell program ships): base-files'
    // scripts of the message of the day are not unpacked, and with their
    // directory gone Debian's pam_motd starts no shell at a login -- it runs
    // `run-parts /etc/update-motd.d` through system() only where the
    // directory is (pam 1.7.0-5, debian/patches/update-motd). An
    // interactive login on a terminal is what a person sees: sshd shows
    // what PAM's session modules said before the shell starts, and that is
    // the static /etc/motd the image holds, from its first line -- a
    // dynamic part, which pam_motd's first line in the SSH stack shows from
    // /run/motd.dynamic, would come before it.
    let at = workspace();
    let (_machine, port, key) = a_machine_to_log_in_to(&at);
    let (read, motd) = logged_in_as("root", port, &at.join("keys/ssh-root"), "cat /etc/motd");
    assert!(read && !motd.trim().is_empty(), "no /etc/motd: {motd}");
    let greeting = acceptance::login::greeted("ada", port, &key, &motd);
    assert!(
        greeting.starts_with(&motd),
        "ada's login on a terminal did not begin with /etc/motd:\n--- /etc/motd\n{motd}\n--- \
       shown\n{greeting}"
    );
    // The trace pam_motd's shell leaves, after logins of root and ada:
    // Debian's patch writes /run/motd.dynamic.new and renames it to
    // /run/motd.dynamic only by that system() call, which it makes only
    // where /etc/update-motd.d is. None of the three is there: an empty
    // directory, which a filter of the files alone would leave, would have
    // started run-parts and left its output, empty, behind.
    let root = at.join("keys/ssh-root");
    let (asked, traces) = logged_in_as(
        "root",
        port,
        &root,
        "for path in /etc/update-motd.d /run/motd.dynamic /run/motd.dynamic.new; do \
       [ -e \"$path\" ] && echo \"$path\"; done; true",
    );
    assert!(
        asked && traces.trim().is_empty(),
        "pam_motd's shell left its trace: {traces}"
    );
    // A console login reaches pam_motd by the same two lines as an SSH
    // login: what is proven of the one holds of the other.
    let (read, lines) = logged_in_as(
        "root",
        port,
        &root,
        "grep -h '^session.*pam_motd' /etc/pam.d/sshd; echo --; \
       grep -h '^session.*pam_motd' /etc/pam.d/login",
    );
    // Each line's words, whatever the space between them.
    let words = |stack: &str| -> Vec<Vec<String>> {
        stack
            .lines()
            .map(|line| line.split_whitespace().map(str::to_owned).collect())
            .collect()
    };
    let (sshd, login) = lines.split_once("--\n").unwrap_or_default();
    assert!(
        read && words(sshd).len() == 2 && words(sshd) == words(login),
        "the SSH and the console stacks reach pam_motd differently:\n{lines}"
    );
}

#[test]
fn a_machine_joins_its_wlan_through_an_access_point_the_test_stands_for() {
    // The radio fixture as `atomos test` tests it: its WLAN's access point
    // stood for on the kernel's simulated radios, bridged to a wire the
    // prober stands on the network at, letting in with the passphrase the
    // vault holds -- which the keyring hands NetworkManager -- and the
    // radio's supplicant confined. Booted twice, the second time to break
    // what it claims, and disturbed: a cable pulled on the WLAN's wire is the
    // access point's uplink gone, and the access point is taken off the air.
    let at = workspace();
    let configuration = changed_in_its_project(&at, RADIO_CONFIGURATION, |fixture| fixture);
    let named = configuration.as_os_str();
    admitted(named);
    atomos_stored((named, "shop-wifi"), "the shop floor's passphrase");
    // The world's resolvers gone are the gateway's to disturb: the same to
    // every machine. Its cables, its DHCP, a reset and a reboot
    // are the WLAN's own here; a delayed and a lossy link the neighbours'.
    let (said, passed) = atomos_test_told(
        &configuration,
        &at,
        &[
            "--yes",
            "--leave-out",
            "disk",
            "--leave-out",
            "dns",
            "--leave-out",
            "delay",
            "--leave-out",
            "loss",
            "--unbroken",
            FIREWALL_ANSWERS,
            "--unbroken",
            THE_FLAGSHIP_BREAKS,
            "--leave-out",
            THE_FLAGSHIP_ATTACKS,
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(said.contains("Breaking passed"), "{said}");
    assert!(said.contains("Disturbing passed"), "{said}");
    // Its access point off the air a minute -- the drivers module's fault --
    // and the machine joined again.
    assert!(said.contains("its access points off the air"), "{said}");
    assert!(
        said.contains("from inside, by its daemon, and from its 2 networks"),
        "{said}"
    );
    only_the_flagship_s_attacks_not_asked(&said);
    // On its radio, as it ships; joined with the vault's passphrase, by SAE,
    // as NetworkManager -- root -- asks the supplicant over the bus, where a
    // member of `netdev` is refused (decision 0243, point 9); its supplicant
    // confined; told its country; and asked from the WLAN as from any
    // network.
    for claim in [
        "networks:on_port/shop",
        "networks:up/shop",
        "networks:secret_from_vault/shop",
        "networks:wifi_sae_agreed/shop",
        "hardware:wifi/supplicant_callers",
        "hardening:confined/wpa_supplicant.service",
        "hardware:wifi/country",
        "ssh:closed/shop",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
    // Broken, its supplicant is found stopped -- not started again by
    // NetworkManager's call on the bus while it is asked, which an
    // `activating` would say: NetworkManager asks for it again whenever it
    // is gone.
    assert!(
        said.lines().any(|line| {
            line.contains("\u{2713} hardening:running/wpa_supplicant.service [")
                && line.contains("ActiveState=inactive")
        }),
        "the supplicant was not found stopped while broken:\n{said}"
    );
}

// --- what a login may hold ------------------------------------------------

#[test]
fn a_login_that_fills_memory_takes_itself_down_and_nothing_else() {
    // Q-229, measurement 0052: on a machine of 1 GiB, a login that wrote what
    // does not compress to /tmp and /dev/shm -- each within the half of the
    // memory Debian gives it -- took the machine down, and the kernel killed
    // NetworkManager and the clock for it. Now each login's /tmp, /var/tmp
    // and /dev/shm are a tenth of the memory and its own, each login holds a
    // fifth and every login together a quarter: what fills one is told the
    // disk is full; what fills them all is killed, and only it -- not even
    // its account's other processes; and the machine runs on, every claim
    // holding again.
    let at = workspace();
    let (mut machine, port, key) = a_machine_to_log_in_to(&at);

    // What a login legitimately does with its /tmp, it does.
    let (ended, kept) = logged_in(
        port,
        &key,
        "head -c 50M /dev/urandom > /tmp/kept && echo kept",
    );
    assert!(ended && kept.contains("kept"), "{kept}");

    // Past a tenth: the disk is full, for it.
    let (_, full) = logged_in(
        port,
        &key,
        "head -c 200M /dev/urandom > /tmp/fill; echo \"wrote $?\"",
    );
    assert!(
        full.contains("No space left on device") && full.contains("wrote 1"),
        "{full}"
    );

    // Past a fifth, its three together: killed, it alone.
    let (_, filled) = logged_in(
        port,
        &key,
        "for d in /tmp /var/tmp /dev/shm; do head -c 200M /dev/urandom > $d/fill; done; \
       echo survived",
    );
    assert!(!filled.contains("survived"), "{filled}");
    let killed = plain(&machine.said());
    let kills: Vec<&str> = killed
        .lines()
        .filter(|line| line.contains("oom-kill:"))
        .collect();
    assert!(!kills.is_empty(), "nothing was killed:\n{}", tail(&killed));
    // Held to the login's own limit and inside its session, by what a line
    // says whatever byte of it the serial line doubled: `task__memcg=` once
    // made a kill inside the login read as one outside it. A kill outside
    // would be the whole machine's -- CONSTRAINT_NONE -- or name a
    // service's slice.
    assert!(
        kills.iter().all(|kill| {
            kill.contains("constraint=CONSTRAINT_MEMCG")
                && kill.contains("/user.slice/user-")
                && kill.contains(".slice/session-")
                && !kill.contains("/system.slice/")
        }),
        "the kernel killed outside the login that filled what it may hold:\n{}",
        kills.join("\n")
    );

    // And what it wrote went with it: the next login has all of its own,
    // and the machine runs on -- every claim holding again.
    let (ended, after) = logged_in(
        port,
        &key,
        "df --output=used -B1M /tmp /var/tmp /dev/shm | tail -n +2 | tr -s ' \n' ' '",
    );
    assert!(ended, "nobody could log in after it:\n{after}");
    assert!(
        after.split_whitespace().all(|used| used == "0"),
        "what the login that was killed wrote is still there: {after}"
    );
    let again = machine.ask_again(Timeout::Scenario);
    every_claim_it_makes_about_itself(&again, &[], 20);
    drop(machine);
}

/// Verifies: REQ-SEC-15, REQ-SEC-16. Technique: partition. Oracle: observation.
///
/// SSH's ways in on a running machine, each by OpenSSH's own client. A
/// person whose login shell is no shell -- `bea`, `/usr/sbin/nologin` --
/// moves a file both ways by SFTP, `sshd`'s own, which never runs a
/// program through that shell (Q-057 as amended 2026-12-24), while a
/// command she asks for is refused by it. And an RSA key, laid by root
/// into `ada`'s own file of keys behind the build's back, signs nobody in:
/// `sshd` names the signatures it takes, Ed25519's two alone
/// (`server-sig-algs`), the client, told so, has nothing to sign with and
/// is refused, and `sshd`'s own reading for `ada` accepts Ed25519's keys
/// alone (the owner, 2026-12-24 01:20).
#[test]
fn a_person_without_a_shell_moves_files_by_sftp_and_an_rsa_key_is_refused() {
    let at = workspace();
    let (machine, port, key) =
        a_machine_of_its_project_to_log_in_to(&at, machine::mebibytes(1024), |project| {
            let file = project.join("bounded.atomos.yaml");
            let public = std::fs::read_to_string(project.join("key.pub")).expect("ada's key");
            let text = std::fs::read_to_string(&file).expect("the machine's file");
            let text = edited(
                &text,
                "\nssh:\n",
                "  - name: bea\n    shell: /usr/sbin/nologin\n    service: false\n\nssh:\n",
            );
            let text = edited(
                &text,
                "    - user: root\n",
                &format!(
                    "    - user: bea\n      keys:\n        - {}\n    - user: root\n",
                    public.trim()
                ),
            );
            std::fs::write(&file, text).expect("written");
        });
    // bea's shell is no shell: a command she asks for is refused by it.
    let (ended, refused) = logged_in_as("bea", port, &key, "true");
    assert!(
        !ended && refused.contains("This account is currently not available"),
        "{refused}"
    );
    // And SFTP moves a file there and back all the same.
    let sent = at.join("sent");
    let back = at.join("back");
    std::fs::write(&sent, "a file of bea's\n").expect("written");
    let batch = at.join("batch");
    std::fs::write(
        &batch,
        format!(
            "put {} /tmp/moved\nget /tmp/moved {}\n",
            sent.display(),
            back.display()
        ),
    )
    .expect("written");
    let sftp = moved_by_sftp("bea", port, &key, &batch);
    assert!(
        sftp.status.success(),
        "SFTP did not move bea's file: {}{}\n{}",
        String::from_utf8_lossy(&sftp.stdout),
        String::from_utf8_lossy(&sftp.stderr),
        tail(&plain(&machine.said()))
    );
    assert_eq!(
        std::fs::read_to_string(&back).expect("it came back"),
        "a file of bea's\n"
    );

    // An RSA key, as long as the BSI asks, laid into ada's own file by root.
    let rsa = at.join("rsa");
    let made = atomos_testkit::run::command("ssh-keygen")
        .args([
            "-q", "-t", "rsa", "-b", "3072", "-N", "", "-C", "ada@rsa", "-f",
        ])
        .arg(&rsa)
        .status()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    assert!(made.success(), "no RSA key was made");
    let (laid, said) = handed_as(
        "root",
        port,
        &at.join("keys/ssh-root"),
        "cat >> /etc/atomos/ssh/ada",
        &std::fs::read(rsa.with_extension("pub")).expect("its public half"),
    );
    assert!(laid, "root could not lay the key: {said}");
    let tried = atomos_testkit::run::command("ssh")
        .arg("-v")
        .arg("-i")
        .arg(&rsa)
        .args(client_options(port))
        .args(["ada@127.0.0.1", "true"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("ssh runs; the effect stage checks that it is installed");
    let told = String::from_utf8_lossy(&tried.stderr);
    assert!(
        !tried.status.success()
            && told.contains("server-sig-algs=<ssh-ed25519,sk-ssh-ed25519@openssh.com>")
            && told.contains("corresponding algorithm not supported by server")
            && told.contains("Permission denied (publickey)"),
        "the RSA key was not refused for want of a signature sshd takes:\n{told}"
    );
    // What sshd advertises is not what decides: its own reading for ada,
    // with whatever its directory holds read first, accepts Ed25519's keys
    // alone. (OpenSSH's client never signs with a key whose algorithm
    // server-sig-algs leaves out, whatever it is told, so no client here can
    // offer it the RSA signature to refuse.)
    let (read, accepted) = logged_in_as(
        "root",
        port,
        &at.join("keys/ssh-root"),
        "sshd -T -C user=ada,host=client,addr=10.0.2.2 | grep '^pubkeyacceptedalgorithms '",
    );
    assert!(
        read && accepted.trim()
            == "pubkeyacceptedalgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,\
                sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com",
        "sshd takes other keys than Ed25519's for ada: {accepted}"
    );
    drop(machine);
}

// --- the administrators' rights --------------------------------------------

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_right_held_on_a_machine_makes_no_login_there_and_its_people_log_in_as_declared() {
    // Decision 0096 on a running machine: tester holds `full`, dora
    // `diagnostics` on `bounded`. A right admits an administrator to what
    // reads the machine from afar and makes no account at it: the accounts
    // with a login are those bounded declares, sshd lets in exactly
    // `ssh.users`, dora's key is refused as each declared account and for
    // a name no declaration makes -- sshd's journal saying of that very
    // connection that there is no such user -- and ada still logs in.
    let at = workspace();
    let mut dora = None;
    // The memory its image recommends: a machine of a project with an
    // administrator is held to the minimum (decision 0099). Its maker has
    // logged in as ada and as root before it answers.
    let (machine, port, ada) =
        a_machine_of_its_project_to_log_in_to(&at, machine::mebibytes(2048), |project| {
            dora = Some(admitted_to_diagnose(project));
        });
    let dora = dora.expect("the administrator admitted");
    let root = at.join("keys/ssh-root");

    // The accounts with a login: root and ada, as bounded declares them,
    // and Debian's `sync`, whose shell, /bin/sync, flushes the disks and
    // ends. Every other account's shell refuses.
    let (ended, passwd) = logged_in_as("root", port, &root, "getent passwd");
    assert!(ended, "root could not read the accounts: {passwd}");
    let logins: Vec<&str> = passwd
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            let [name, _, _, _, _, _, shell] = fields.as_slice() else {
                return None;
            };
            (!matches!(
                *shell,
                "/usr/sbin/nologin" | "/bin/false" | "/usr/bin/false"
            ))
            .then_some(*name)
        })
        .collect();
    eprintln!("the accounts with a login: {logins:?}");
    assert_eq!(logins, ["root", "sync", "ada"], "{passwd}");
    // sshd, as it reads its configuration for a connection: `ssh.users`
    // alone, in its order.
    let (ended, read) = logged_in_as(
        "root",
        port,
        &root,
        "sshd -T -C user=ada,host=client,addr=10.0.2.2",
    );
    assert!(ended, "sshd did not say its configuration: {read}");
    let allowed: Vec<&str> = read
        .lines()
        .filter_map(|line| line.strip_prefix("allowusers "))
        .flat_map(str::split_whitespace)
        .collect();
    eprintln!("sshd -T allowusers: {allowed:?}");
    assert_eq!(allowed, ["ada", "root"], "{read}");
    // What it has said so far: sshd's penalties are read against it.
    let before = plain(&machine.said());

    // dora's key, for a name no declaration makes, through a connection
    // whose source port is known: refused by key, as sshd refuses any.
    let (denied, said, source) = refused_through_a_relay(RETIRED_PRINCIPAL, port, &dora);
    eprintln!(
        "dora as {RETIRED_PRINCIPAL}, source port {source}: {}",
        said.trim()
    );
    assert!(
        denied,
        "dora was not refused as {RETIRED_PRINCIPAL}: {said}"
    );
    // And as each declared account: no key of hers is on the machine.
    let declared = ["ada", "root"];
    for user in declared {
        assert!(
            refused_by_key(user, port, &dora),
            "dora was not refused as {user}"
        );
    }
    // ada logs in still: the refusals were sshd's, of that key -- asked
    // once, as no penalty of theirs refuses her.
    let penalties =
        let_in_past_the_refusals(&machine, port, &ada, &read, &before, 1 + declared.len());
    eprintln!("{penalties}");
    // sshd's journal of this boot: that connection, by its source port,
    // was for a user the machine does not have. Read by the identifiers
    // sshd's programs give their lines, which each record carries itself:
    // journald takes the unit from the sender's cgroup as it receives a
    // line, and a refused connection's `sshd-session` can end before then
    // (11 ms, in a look effect under load), its lines left without one.
    // And read once journald has written what it was sent: the process
    // sends its line before it closes the connection the client saw
    // refused, and journald takes it from its socket whenever it next
    // runs, which a loaded machine makes later than that close;
    // `journalctl --sync` returns once every line sent before it is
    // written (journalctl(1)).
    let wanted = format!("Invalid user {RETIRED_PRINCIPAL} from 10.0.2.2 port {source}");
    let (ended, journal) = logged_in_as(
        "root",
        port,
        &root,
        "journalctl --sync && journalctl -b -q --no-pager -o cat -t sshd -t sshd-session -t sshd-auth",
    );
    assert!(ended, "root could not read sshd's journal: {journal}");
    // Each key refused by the one file alone: no program was asked for
    // keys, nor one named that could not be run (OpenSSH runs even
    // `AuthorizedKeysCommand none`).
    let asked: Vec<&str> = journal
        .lines()
        .filter(|line| line.contains("AuthorizedKeysCommand"))
        .collect();
    assert_eq!(
        asked,
        Vec::<&str>::new(),
        "sshd asked for a program for keys"
    );
    let connection: Vec<&str> = journal
        .lines()
        .filter(|line| line.contains(&format!(" port {source}")))
        .collect();
    eprintln!(
        "sshd's journal of that connection:\n{}",
        connection.join("\n")
    );
    assert!(
        connection.contains(&wanted.as_str()),
        "{wanted:?} is not in sshd's journal:\n{journal}"
    );
    drop(machine);
}

/// ada, by her key `ada`, let in through `port` at her one ask, after
/// `refusals` refused keys from the address every connection of QEMU's
/// user network comes from, 10.0.2.2 -- `read` what `sshd -T` said of its
/// configuration before them, `before` what the machine had said.
///
/// No wait: whether sshd refuses ada follows from its configuration
/// (`PerSourcePenalties`, the ssh module's, as `sshd -T` says it). A
/// failed authentication costs its address `authfail` seconds of penalty,
/// and sshd refuses the address only while more than `min` seconds of it
/// are outstanding: OpenSSH's srclimit.c, `srclimit_penalise`, makes a new
/// penalty active only above the minimum, and activates one it adds to
/// only once what is left of it is above the minimum. A penalty the
/// refusals opened holds at most their seconds; where those are not above
/// the minimum it is never activated, and ada meets none. What the
/// configuration cannot say is whether a penalty was still outstanding
/// from before them, which they would have added to: sshd's own line that
/// one of them opened a penalty anew says there was none. That line is
/// read on the serial console, to which journald forwards every line of
/// the journal (the test images' command line), and not in the journal,
/// which is read over SSH -- from 10.0.2.2 as well.
///
/// Answers sshd's penalties as it read them, and its lines of the
/// penalties of 10.0.2.2 this boot.
fn let_in_past_the_refusals(
    machine: &Machine,
    port: u16,
    ada: &Path,
    read: &str,
    before: &str,
    refusals: usize,
) -> String {
    let penalties = read
        .lines()
        .find_map(|line| line.strip_prefix("persourcepenalties "))
        .unwrap_or_else(|| panic!("sshd did not say its penalties: {read}"));
    let penalty = |name: &str| -> u64 {
        penalties
            .split_whitespace()
            .find_map(|field| field.strip_prefix(name)?.strip_prefix(':')?.parse().ok())
            .unwrap_or_else(|| panic!("sshd's penalties say no {name}: {penalties}"))
    };
    let (failed, refused_above) = (penalty("authfail"), penalty("min"));
    let refusals = u64::try_from(refusals).expect("a count of refusals");
    assert!(
        refusals * failed <= refused_above,
        "{refusals} refusals of {failed} seconds each are more than the {refused_above} \
       seconds above which sshd refuses their address: {penalties}"
    );
    // sshd's words, as it opens a penalty of the address for a failed
    // authentication, and as it starts to refuse the address.
    let opened = format!(
        "srclimit_penalise: ipv4: new 10.0.2.2/32 deferred penalty of {failed} seconds \
       for penalty: failed authentication"
    );
    let activated = "srclimit_penalise: 10.0.2.2/32: activating ipv4 penalty of";
    let anew = |said: &str| {
        plain(said).matches(opened.as_str()).count() > before.matches(opened.as_str()).count()
    };
    let said = machine.waiting_for(
        &format!("{opened:?} after the refusals"),
        Timeout::Start,
        anew,
    );
    assert!(
        anew(&said),
        "sshd opened no penalty of 10.0.2.2 anew as it refused the keys: {opened:?} is not \
       said after the refusals\n{}",
        tail(&plain(&said))
    );
    let (ended, said) = logged_in_as("ada", port, ada, "id -un");
    let console = plain(&machine.said());
    let penalised: Vec<&str> = console
        .lines()
        .filter(|line| line.contains("srclimit_penalise") && line.contains("10.0.2.2/32"))
        .collect();
    assert!(
        ended,
        "ada was not let in after the refusals: {said}\n{}",
        tail(&console)
    );
    assert_eq!(said.trim(), "ada");
    assert_eq!(
        console.matches(activated).count(),
        before.matches(activated).count(),
        "sshd activated a penalty of 10.0.2.2 with the refusals:\n{}",
        penalised.join("\n")
    );
    format!(
        "sshd -T persourcepenalties: {penalties}\nsshd's penalties of 10.0.2.2 this boot:\n{}",
        penalised.join("\n")
    )
}

// --- the prober ------------------------------------------------------------

#[test]
fn a_prober_asks_a_gateway_what_only_its_networks_can_answer() {
    // Q-144 end to end: every claim about a port answering from a network, and
    // about traffic crossing between two, that the gateway's own daemon can
    // only say is asked elsewhere, asked by a second machine with a card on
    // each of its wires -- a client where the gateway hands out addresses, the
    // world where it takes one, a neighbour where it does neither. The
    // gateway opens its vault from its hypervisor, and a WireGuard access
    // joins its private network beside the wire: whether the wire answers for
    // the peer is asked there too.
    let at = workspace();
    let gateway_at = at.directory("gateway");
    let configuration = gateway_with_wireguard(&gateway_at);
    built_answering(
        &gateway_at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let prober_at = at.directory("prober");
    the_prober_built(&prober_at);
    the_prober_goes_without_the_package_tooling(&prober_at);
    let (
        claims,
        [
            claims_file,
            networks_file,
            world_file,
            wires_file,
            zone_file,
            clock_file,
        ],
    ) = handed_to_the_prober(&prober_at, &configuration);

    // The prober first, listening on every wire; the gateway connects to it.
    let prober_cards: Vec<Card> = GATEWAY_WIRES
        .iter()
        .enumerate()
        .map(|(index, (_, _, _, mac))| card(mac, None, wire(&prober_at, index, true)))
        .collect();
    let prober = standing(
        &prober_at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(1536),
            disks: vec![booted_from(&started_from(&prober_at))],
            cards: prober_cards,
            handed: [
                ("claims", claims_file.clone()),
                ("networks", networks_file.clone()),
                ("world", world_file.clone()),
                ("wires", wires_file.clone()),
                ("zone", zone_file.clone()),
                ("clock", clock_file.clone()),
                // The instance's root, as `atomos test` hands it from the
                // keys directory: what the clock's NTS is served by (Q-263);
                // packed, as the prober unpacks every file it is handed.
                (
                    "authority",
                    atomos_test_image::handed::written(
                        &prober_at,
                        "authority",
                        &std::fs::read_to_string(
                            gateway_at.join("atomos.project.keys").join("ca-root.crt"),
                        )
                        .expect("the instance's root"),
                    )
                    .expect("handed"),
                ),
            ]
            .into_iter()
            .map(|(name, file)| Handed {
                name: name.to_owned(),
                file,
            })
            .collect(),
            ports: vec![qemu::asked(&prober_at)],
            ..described(&prober_at)
        },
    );

    let gateway_cards: Vec<Card> = GATEWAY_WIRES
        .iter()
        .enumerate()
        .map(|(index, (_, mac, slot, _))| card(mac, Some(*slot), wire(&prober_at, index, false)))
        .collect();
    let own = vault_secret(&gateway_at, "machines/gateway/passphrase");
    let mut gateway = Machine::start(
        &enrolled_firmware(&gateway_at.join("keys"), &gateway_at),
        &gateway_at,
        &on_what_it_needs(
            &gateway_at,
            machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                disks: vec![booted_from(&started_from(&gateway_at))],
                cards: gateway_cards,
                credentials: vec![credential("atomos.vault", &own)],
                // Asked on its line what each part of it held, once the
                // prober asked everything.
                ports: vec![qemu::asked(&gateway_at)],
                // On the prober's wires: started in the test's workspace, which
                // holds both machines' directories.
                directory: enclosing(&[&prober_at, &gateway_at]),
                ..described(&gateway_at)
            },
        ),
    );
    let gateway_said = reported_at(&gateway, 0, Timeout::Boot);
    let prober_said = prober.until_answered(&["TESTD probed summary"], Timeout::Scenario);

    every_claim_it_makes_about_itself(&gateway_said, &[], 40);
    every_claim_it_makes_about_itself(&prober_said, &[], 10);
    the_prober_asked_every_one(&claims, &prober_said);
    // What each part of it held at most, its networks served to the prober
    // and every claim answered, within what the requirements count it by
    // (measurement 0240).
    every_part_held_within_its_share(
        &mut gateway,
        "gateway",
        GATEWAY,
        its_uki(&output(&gateway_at, "manifest.json")),
    );
}

// --- Secure Boot -------------------------------------------------------------

#[test]
fn a_signed_image_boots_under_secure_boot_and_one_changed_byte_does_not() {
    // Q-137 end to end: the build signs the UKI with the db key it finds
    // beside the configuration's other keys -- here one of the test's own --
    // and firmware that enforces Secure Boot, its variables enrolling the
    // key's certificate (M0.47), starts it. The same UKI with one byte of its
    // initramfs changed is refused before a byte of it runs. The system in
    // its slot is outside the UKI, held by dm-verity to the root hash on the
    // signed command line (decision 0061), which reads a changed block there
    // as an error, or corrects it by its parity, and never as it was changed.
    let at = workspace();
    let keys = at.join("keys");
    signing_keys(&keys);
    let configuration = changed_in_its_project(&at, SIGNED_CONFIGURATION, |fixture| fixture);
    built(&at, &configuration.display().to_string(), false, None);

    // The disk the installer wrote from the build, signed: it starts, and
    // comes up.
    let shipped_at = at.join("shipped-machine");
    std::fs::create_dir_all(&shipped_at).expect("a directory for the machine");
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &shipped_at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            // The raw disk itself, as its hypervisor imports it (Q-427).
            disks: vec![machine::Disk {
                format: machine::Format::Raw,
                ..booted_from(&output(&at, "img"))
            }],
            ..described(&shipped_at)
        },
    );
    let said = plain(&machine.until(&["Reached target multi-user.target"], Timeout::Boot));
    assert!(
        said.contains("Secure boot enabled") && said.contains("Reached target multi-user.target"),
        "the signed image did not come up with Secure Boot on:\n{}",
        tail(&said)
    );
    // Stopped rather than powered off: a machine with nothing on it has no
    // D-Bus, so nothing answers its power button (Q-165).
    drop(machine);

    // And what it claims about itself, asked under the lockdown Secure Boot
    // puts it in: from the image made from it for a test, signed here with
    // the same key. A build never signs a test image -- one with a daemon
    // that runs what it is asked would start on every machine that trusts
    // the key -- and the test's
    // key is trusted by nothing but this firmware.
    let fitted = atomos_test_image::tested(
        &std::fs::read(output(&at, "efi")).expect("the UKI"),
        &atomos_test_image::fitting::TestFitting::alone(
            &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
        ),
    )
    .unwrap_or_else(|why| panic!("the image made from it for a test: {why}"));
    around(
        &started_from(&at),
        &signed_as_built(&at, &fitted),
        &listed_on(&output(&at, "img")),
        Starting::Disk(&output(&at, "img")),
    );
    let tested_at = at.join("tested-machine");
    std::fs::create_dir_all(&tested_at).expect("a directory for the machine");
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &tested_at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&started_from(&at))],
            ports: vec![qemu::asked(&tested_at)],
            ..described(&tested_at)
        },
    );
    let answered = reported_at(&machine, 0, Timeout::Boot);
    let said = plain(&machine.said());
    assert!(
        said.contains("Secure boot enabled"),
        "the kernel did not find Secure Boot on:\n{}",
        tail(&said)
    );
    every_claim_it_makes_about_itself(&answered, &[], 10);
    drop(machine);

    // The UKI on its own, one byte of its initramfs at its end changed: the
    // certificate table follows the initramfs, and the byte is a page before
    // it.
    let mut uki = std::fs::read(output(&at, "efi")).expect("the UKI");
    let pe = u32::from_le_bytes(uki[0x3C..0x40].try_into().expect("four bytes")) as usize;
    let entry = pe + 24 + 112 + 4 * 8;
    let table = u32::from_le_bytes(uki[entry..entry + 4].try_into().expect("four bytes")) as usize;
    assert!(table > 0, "the UKI carries a signature");
    uki[table - 4096] ^= 0x01;
    let esp = at.join("changed");
    std::fs::create_dir_all(esp.join("EFI/BOOT")).expect("an ESP");
    std::fs::write(esp.join("EFI/BOOT/BOOTX64.EFI"), &uki).expect("the changed UKI");
    let changed_at = at.join("changed-machine");
    std::fs::create_dir_all(&changed_at).expect("a directory for the second machine");
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &changed_at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![qemu::esp(&esp)],
            ..described(&changed_at)
        },
    );
    let said = plain(&machine.until_any(&["Linux version", "Access Denied"], Timeout::Boot));
    assert!(
        said.contains("Access Denied") && !said.contains("Linux version"),
        "a changed UKI was not refused:\n{}",
        tail(&said)
    );
}

// --- a router's threat feeds ----------------------------------------------

#[test]
fn a_router_refuses_what_its_threat_feed_lists() {
    // Decisions 0089 and 0092: every claim holds and is broken, the
    // feeds', the countries' and the operator's tests but those of steps,
    // which the tests beside it take, one each.
    refused_and_let_through(&workspace());
}

// Each of the gateway's tests of steps (decision 0277 §3) a test of its
// own, asked alone in a world of its own and broken by its last check there
// ([`step_taken`]), beside the test of the feeds and each other, as they
// share nothing; `every_test_of_steps_is_a_test_of_its_own` holds them to
// the gateway's.

#[test]
fn a_router_refuses_a_name_its_collection_lists() {
    // Decisions 0089 and 0277 §3.
    step_taken(&workspace(), "tests:a-collected-name-is-refused");
}

#[test]
fn a_router_keeps_its_collection_s_version_before_where_a_fetch_fails() {
    // Decisions 0089 and 0277 §3.
    step_taken(
        &workspace(),
        "tests:a-failed-collection-fetch-keeps-the-version-before",
    );
}

#[test]
fn a_router_keeps_its_firewall_s_set_where_a_fetch_fails() {
    // Decisions 0089 and 0277 §3.
    step_taken(
        &workspace(),
        "tests:a-failed-fetch-keeps-the-firewall-s-set",
    );
}

#[test]
fn a_router_keeps_the_version_before_where_its_threat_feed_fails() {
    // Decisions 0089 and 0277 §3.
    step_taken(
        &workspace(),
        "tests:a-failed-fetch-keeps-the-version-before",
    );
}

#[test]
fn a_router_refuses_an_answer_its_threat_feed_lists() {
    // Decisions 0089 and 0277 §3.
    step_taken(&workspace(), "tests:a-listed-answer-is-refused");
}

#[test]
fn a_router_takes_an_address_it_needs_out_of_a_version() {
    // Decisions 0089 and 0277 §3.
    step_taken(
        &workspace(),
        "tests:a-needed-address-is-taken-out-of-a-version",
    );
}

#[test]
fn a_router_refuses_a_collection_s_version_that_would_empty_it() {
    // Decisions 0089 and 0277 §3.
    step_taken(&workspace(), "tests:a-vanished-collection-is-refused");
}

#[test]
fn a_router_refuses_a_version_that_would_empty_a_large_zone() {
    // Decisions 0089 and 0277 §3.
    step_taken(&workspace(), "tests:a-vanished-version-is-refused");
}

#[test]
fn every_test_of_steps_is_a_test_of_its_own() {
    // Technique: a registry held to what it registers. Oracle: the
    // gateway's tests of steps, each named by exactly one test of this file
    // -- `step_taken` refuses a name that is none of them -- and the file's
    // tests that take a step as many as the steps.
    let source = include_str!("qemu.rs");
    for step in acceptance::threats::STEPS {
        assert_eq!(source.matches(&format!("\"{step}\"")).count(), 1, "{step}");
    }
    assert_eq!(
        source.matches("step_taken(").count(),
        acceptance::threats::STEPS.len() + 1,
        "a call of `step_taken` a step, and this pattern's own"
    );
}

// --- the flagship, bound ----------------------------------------------------

/// Verifies: REQ-BOOT-222. Technique: state-transition. Oracle: observation.
#[test]
fn the_flagship_bound_by_atomos_test_holds_every_claim() {
    // The flagship example as an operator tests it, its file server booted
    // beside it: their networks bound to the sockets their files name
    // (Q-052) -- by their files until brief 03-settingspermachine lets each
    // be given its settings ([`flagship_bound`]) -- so that each has its
    // keyfile and the keyring its table; the provider in front of `external`,
    // letting in the account it dials with the password its vault holds;
    // the prober the world beyond it, whose clock the machine sets its own
    // by; and its vault opened by its TPM, `atomos test` standing in for
    // atomos Setup (decision 0258). Every claim it makes is asked -- none
    // left out -- and judged as `atomos test` judges it: held, from inside
    // and from its networks; but the two below, which nothing asks yet.
    // Then booted again to break each (Q-230): none may hold while broken,
    // none be left unmended, and none be without a breaker. Not disturbed:
    // the gateway fixture's test disturbs a gateway, and the vaulted
    // machine's a dialled session.
    let at = workspace();
    let gateway = flagship_bound(&at);
    let (said, passed) = atomos_test_told(
        &gateway,
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--unbroken",
            FIREWALL_ANSWERS,
        ],
        &[PASSPHRASE],
    );
    // Every verdict as `atomos test` said it, for the run's log to quote
    // (shown where the test's output is not captured).
    println!("{said}");
    assert!(passed, "the claims did not all hold:\n{said}");
    // Not asked: the content and the mode of the file the gateway copies
    // into /etc/motd, exactly. What it was copied from is in the project on
    // the machine that built the image, and `atomos test` hands the prober
    // the sources of the operator's tests alone, never those of a `files:`
    // block -- until brief 01-filessources hands them to whoever judges the
    // claims, and this list is empty.
    let unasked = not_asked(&said);
    assert!(
        said.contains("Not asked  2")
            && unasked
                .keys()
                .map(String::as_str)
                .eq(["files:content/etc/motd", "files:mode/etc/motd"])
            && unasked.values().all(|row| row.contains(
                "what the file was copied from is on the machine that built the image, which \
                   this is not, and the prober did not ask it"
            )),
        "not asked: {unasked:?}\n{said}"
    );
    assert!(said.contains("Not built  0"), "{said}");
    assert!(said.contains("Breaking passed"), "{said}");
    the_attackers_past_their_bounds_ended_their_claims(&at);
    // None without a breaker: a claim with none is told as not broken, with
    // why, after the run counts what it breaks -- and "Breaking passed" all
    // the same.
    let (_, broken) = said
        .split_once("each said as it is broken")
        .unwrap_or_else(|| panic!("no breaking run was told:\n{said}"));
    let without: Vec<&str> = broken
        .lines()
        .filter(|line| line.contains(": no breaker for a "))
        .collect();
    assert!(without.is_empty(), "claims without a breaker: {without:?}");
    the_prober_held_its_own_claims(&said);
    // Left unbroken: the scans of every port of each network alone, which
    // the threat feed's router test breaks on its gateway (measurements 0073
    // and 0342) -- every one of them, and nothing else, so that the list
    // cannot grow unseen.
    let unbroken = left_unbroken(&said);
    let scans: std::collections::BTreeSet<&str> = said
        .lines()
        .filter_map(|line| line.split_once("\u{2713} ")?.1.split(" [").next())
        .filter(|claim| claim.starts_with(FIREWALL_ANSWERS))
        .collect();
    assert!(
        !scans.is_empty()
            && unbroken
                .keys()
                .map(String::as_str)
                .eq(scans.iter().copied())
            && unbroken
                .values()
                .all(|selector| selector == FIREWALL_ANSWERS),
        "left unbroken: {unbroken:?}, where the scans are {scans:?}"
    );
    // What the machine built without its settings cannot show: the
    // keyring known to NetworkManager and the session dialled with what
    // the vault holds, and the version judged by a clock set from a source
    // that proved who it is.
    for claim in [
        "vault:known_to_networkmanager",
        "networks:secret_from_vault/external",
        "networks:pppoe_session/external",
        "updates:writer_clock",
        "ingress:privilege_unheld",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
    assert!(
        !said.contains("the ISP's password") && !said.contains(PASSPHRASE),
        "a secret was said"
    );
}

/// That each attack the test daemon watches failed while broken by the
/// proof its watch saw, and not by its judge's window (REQ-BOOT-222): the
/// attacker placed outside the workload's slice, or the workload holding
/// more tasks than its configuration bounds it to -- as the consoles of the
/// run in the workspace `at` say each claim broken.
fn the_attackers_past_their_bounds_ended_their_claims(at: &Path) {
    let lines = atomos_testkit::evidence::console_lines(at);
    let outside = "the attacker ran outside the workload's slice";
    for (claim, proof) in [
        ("fork_bomb", outside),
        ("memory_bomb", outside),
        ("memory_files", outside),
        ("thread_bomb", "the workload held "),
    ] {
        let told = format!("TESTD broken failed exhaustion:{claim} [");
        let why: Vec<&str> = lines
            .iter()
            .filter_map(|line| line.split_once(&told)?.1.split_once('\t'))
            .map(|(_, why)| why)
            .collect();
        assert!(
            !why.is_empty() && why.iter().all(|why| why.starts_with(proof)),
            "exhaustion:{claim} was not ended by its proof ({proof}): {why:?}"
        );
    }
}

/// The prober's card on a project's wire, as the test world's plan draws
/// it -- the first hardware address of the prober's kind
/// (`atomos-cli`'s `testing::plan`) -- which its DHCP client takes its
/// lease with.
const PROBER_ON_THE_WIRE: &str = "52:54:00:a1:00:00";

#[test]
fn ctrl_c_stops_every_machine_a_project_s_test_started() {
    // Ctrl-C stops all (M0.146, REQ-TEST-853): the project's two tests
    // under way at once, each with its machines booted, a person's Ctrl-C
    // -- SIGINT to the command's process group, as a terminal sends it --
    // ends the command and every machine it started, its QEMU and its
    // TPM's emulator, the prober's among them: none is left running,
    // whichever group it was started in. Each is waited for as the kernel
    // says it ends (its pidfd), within a start's while.
    use std::io::{BufRead as _, Write as _};

    use atomos_syscall_process::process::{Pid, Signal, kill_process_group};

    let at = workspace();
    let project = with_its_vault(
        NEIGHBOURS,
        &[
            "atomos.project.yaml",
            "router.atomos.yaml",
            "desk.atomos.yaml",
        ],
        &at.join("neighbours"),
    );
    let mut atomos = atomos_test_command(&project, &at, &["--yes", "--leave-out", "breaking"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("atomos test started");
    // Its vault's passphrase, as a person types it.
    atomos
        .stdin
        .take()
        .expect("its input")
        .write_all(format!("{PASSPHRASE}\n").as_bytes())
        .expect("typed");
    let said = atomos.stderr.take().expect("what it says");
    let (lines, heard) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in std::io::BufReader::new(said).lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                return;
            }
        }
    });
    // A test's prober started: its machines booting, and its QEMU running.
    let until = std::time::Instant::now() + Timeout::Scenario.duration();
    let booted = atomos_testkit::said_lines::first_matching(
        &heard,
        |line| line.contains("Start the prober on "),
        until,
    );
    let started = atomos_testkit::processes::descendants(atomos.id());
    let machines = started
        .iter()
        .filter(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .is_ok_and(|name| name.starts_with("qemu-system"))
        })
        .count();
    // Ctrl-C, sent whatever was seen, so that nothing of the command
    // outlives the test: what has not ended within a start's while is
    // killed by the wait, its group with it.
    let group = Pid::from_child(atomos.id()).expect("its process ID");
    let sent = kill_process_group(group, Signal::INT);
    let ran_on: Vec<_> = started
        .iter()
        .filter(|process| {
            atomos_testkit::processes::ended_within(**process, Timeout::Start.duration())
                != Ok(true)
        })
        .collect();
    let ended = atomos_testkit::run::ended(&atomos, Timeout::Start);
    let status = atomos.wait().expect("reaped");
    drop(heard);
    reader.join().expect("what it said, read");
    assert!(booted.is_some(), "no machine started");
    assert!(machines > 0, "no QEMU among what it started: {started:?}");
    assert_eq!(sent, Ok(()), "Ctrl-C sent");
    assert!(
        ran_on.is_empty(),
        "{ran_on:?}, of what it started, ran on after Ctrl-C"
    );
    assert!(
        ended.expect("waited for"),
        "atomos test ran on after Ctrl-C"
    );
    assert!(!status.success(), "{status:?}");
}

#[test]
fn atomos_test_boots_a_project_s_machines_beside_each_other() {
    // Each machine of the project built once, and each tested with the other
    // booted beside it, a switch on the network they share: the router serves
    // the desk and the prober, and the desk -- tested with the router beside
    // it -- takes its address from the router, where the prober takes its
    // own, and is found by the prober by its name, which the router's
    // resolver answers. Every claim holds on both, the prober's from the
    // network among them, and every disturbance passes.
    //
    // Among them the degraded link (M3.175): each machine's segment delayed
    // by ITU-T Y.1541 class 0's bounds and then lossy at 3GPP QCI 1's, every
    // claim of both machines and the project's own tests asked while the
    // link is degraded and again once it is clear. The project gains one
    // test of its own, a connection to the router's resolver within 100 ms:
    // it holds on a clear link, and the delay alone takes 150 to 250 ms
    // there and back, so it cannot hold meanwhile and is said so, never
    // failed.
    //
    // The desk is named as long as a machine may be, a DNS label's 63
    // bytes, and the cache lies deeper than a socket's address holds: every
    // socket of the run -- the desk's beside the router among them, in the
    // run's `beside` -- has a path no address holds, which `atomos test`
    // once refused as "path must be shorter than SUN_LEN" (2026-12-17).
    let at = workspace();
    // The router's clock is served over NTS from the instance's CA (Q-263).
    let desk = "desk-whose-name-is-as-long-as-a-label-of-the-dns-may-ever-be-xx";
    assert_eq!(desk.len(), 63);
    let project = with_its_vault_one_named_again(
        NEIGHBOURS,
        &[
            "atomos.project.yaml",
            "router.atomos.yaml",
            "desk.atomos.yaml",
        ],
        &at.join("neighbours"),
        ("desk", desk),
    );
    with_a_test_of_its_own(
        &project,
        "  - name: resolver-answers-soon\n    on: router\n    latency: tcp/53\n    within: \
       100ms\n    from: lan\n",
    );
    // The router on a pool (decision 0094): its disturbing round resets and
    // reboots it while the prober and the desk hold the leases they took of
    // it, which a router in memory forgets and hands the next client that
    // asks (archreview-r25 R25-2). Two tests of the project's own read
    // Kea's file on the router in every round, and so after its reset and
    // its reboot: each holder's card is still in it -- the prober's card on
    // the wire, the first the plan draws ([`PROBER_ON_THE_WIRE`]), and the
    // desk's, its socket's.
    for (whose, card) in [
        ("prober", PROBER_ON_THE_WIRE),
        ("desk", "52:54:00:00:32:01"),
    ] {
        with_a_test_of_its_own(
            &project,
            &format!(
                "  - name: the-router-keeps-the-{whose}-s-lease\n    on: router\n    file: \
                 /var/lib/kea/kea-leases4-lan.csv\n    contains: \"{card}\"\n"
            ),
        );
    }
    let router = project.join("router.atomos.yaml");
    let shipped = std::fs::read_to_string(&router).expect("the router's file");
    std::fs::write(&router, kept_on_a_pool(&shipped)).expect("the router on a pool");
    acknowledging(&project, "router.atomos.yaml", ON_A_POOL);
    let deep = at.join("a-cache-that-lies-deeper-than-a-socket-s-address-holds".repeat(2));
    assert!(deep.join("cache").as_os_str().len() > atomos_qemu::directory::ADDRESS_LENGTH);
    // Every report of the run asked for (decision 0277 §6): one record of
    // both machines.
    let reports = at.join("reports");
    std::fs::create_dir_all(&reports).expect("a directory for the reports");
    let asked = every_report(&reports);
    let mut arguments = vec!["--yes", "--leave-out", "breaking", "--leave-out", "disk"];
    arguments.extend(asked.iter().map(String::as_str));
    let (said, passed) = atomos_test_told(&project, &deep, &arguments, &[PASSPHRASE]);
    // The two machines' tests planned before the first boot (M0.146), the
    // router's -- the longer -- first: beside each other where this machine
    // carries both, as a build machine does; one after the other only where
    // the memory free or the processors idle could not carry two, which
    // the plan says with what two could need, more than there is.
    let planned = said
        .lines()
        .position(|line| line.starts_with("note: The machines' tests run "))
        .unwrap_or_else(|| panic!("the plan, said:\n{said}"));
    let first_boot = said
        .lines()
        .position(|line| line.contains("Start the prober on "))
        .unwrap_or_else(|| panic!("a boot, said:\n{said}"));
    assert!(planned < first_boot, "the plan said after a boot:\n{said}");
    let plan = said
        .lines()
        .nth(planned)
        .and_then(|line| line.strip_prefix("note: The machines' tests run "))
        .unwrap_or_default();
    if let Some(why) = plan.strip_prefix(&format!(
        "all at once, the longest first: router and {desk} -- "
    )) {
        assert!(why.starts_with("they need "), "{plan}");
    } else {
        let why = plan
            .strip_prefix(&format!(
                "one at a time, the longest first: router, then {desk} -- 2 at once could need "
            ))
            .unwrap_or_else(|| panic!("neither at once nor bounded: {plan}"));
        more_than_there_is(why);
    }
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(said.matches("Test passed").count(), 2, "{said}");
    assert_eq!(said.matches("Disturbing passed").count(), 2, "{said}");
    reported_alike(
        &reports,
        &["router", desk],
        ("tests:no-telnet-on-lan", "atomos.project.yaml"),
    );
    // Where the release tier breaks, a daemon restarted for claim after
    // claim -- Kea for each network, the time service for each of its
    // claims -- is never refused by systemd's start limit, which
    // `systemctl` says as a start "attempted too often" (stage 3 at
    // 758cedc9): testd has systemd forget every unit's starts before each
    // break and each mend.
    assert!(!said.contains("attempted too often"), "{said}");
    // The root both trust, made by the first of the two builds into the
    // project's vault and said in its summary; found by the second (M3.5).
    assert_eq!(said.matches("Made by this build").count(), 1, "{said}");
    assert!(
        said.contains("the internal CA's root, made now: in"),
        "{said}"
    );
    for (claim, times) in [
        // Asked of each from the network, by the prober across the switch.
        ("ssh:closed/lan", 2),
        ("firewall:answers/lan", 2),
        // The router's DHCP, which served the desk.
        ("networks:served/lan", 1),
        // And its name, which the router answers with that address, asked
        // on the desk of the router alone.
        ("networks:named/lan", 1),
        // The project's own test of the router, asked from the network.
        ("tests:no-telnet-on-lan", 1),
        // The router's resolver under atomos's own unit, as systemd reads
        // it, and nothing of Debian's units, their helper or the System V
        // script on the machine built from Debian's archive (Q-091).
        ("hardening:own_unit/unbound.service", 1),
        // And Debian's control program of it not there: atomos's own
        // client tells it, its reload included (decision 0313).
        ("hardening:not_shipped/unbound_control", 1),
        // The router's leases, each as its holder's, kept on its pool: a
        // claim of the router alone, asked in every round of it; and the
        // prober's and the desk's in Kea's file there.
        ("state:outlived/var/lib/kea", 1),
        ("tests:the-router-keeps-the-prober-s-lease", 1),
        ("tests:the-router-keeps-the-desk-s-lease", 1),
    ] {
        assert_eq!(
            held_when_first_told(&said, claim),
            times,
            "{claim}:\n{said}"
        );
    }
    // Each machine's segment delayed, then lossy, every claim held
    // meanwhile and again, the router's quick test said apart.
    held_through_a_degraded_link(&said, "a connection made within 100 ms");
    // Each machine reset and rebooted, and every claim of it held again
    // after each ("Disturbing passed" twice, above): of the router, the
    // prober's and the desk's cards still in Kea's file, and
    // `state:outlived/var/lib/kea` -- every lease it held before the reset
    // and the reboot still the same card's after, its address held by no
    // other. So Kea offered neither address to another client, and no
    // client of the prober's was handed one to decline (archreview-r25
    // R25-2).
    let summed = columns(&said);
    for done in ["its reset button pressed", "rebooted"] {
        assert_eq!(summed.matches(done).count(), 2, "{done}:\n{said}");
    }
    // And it held on the clear link, first and after.
    assert!(
        said.contains("\u{2713} tests:resolver-answers-soon ["),
        "{said}"
    );
}

#[test]
fn a_client_kept_apart_on_a_wire_reaches_what_a_machine_opens_there_with_the_router_beside() {
    // The coordinator's decision of 2026-12-22 on Q-492's first slice: on a
    // wire, the router answers for no address but its own until atomos
    // knows the switch keeps its ports apart, and so a client of the
    // network -- the prober, taking the latest answer for a neighbour as
    // Windows and macOS do -- reaches the file server directly, on what the
    // server opens there, and every byte it sends is acknowledged. Had the
    // router answered for the server's address (`proxy_arp_pvlan`), the
    // client's packets would go one way through it and the server's answers
    // past it, and the router's tracking would drop the client's bytes after
    // the handshake: the claim asks it with the router booted beside the
    // server. And the router's build says once that isolation on its wire
    // depends on the switch (`clients-isolated-on-a-wire`).
    let at = workspace();
    let project = with_its_vault(
        APART,
        &[
            "atomos.project.yaml",
            "router.atomos.yaml",
            "files.atomos.yaml",
        ],
        &at.join("apart"),
    );
    let (said, passed) = atomos_test_told(
        &project,
        &at,
        &[
            "--yes",
            "--leave-out",
            "breaking",
            "--leave-out",
            "disturbing",
            "--leave-out",
            "disk",
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(said.matches("Test passed").count(), 2, "{said}");
    assert_eq!(
        held_when_first_told(&said, "networks:reached_apart/lan/tcp/22"),
        1,
        "{said}"
    );
    assert!(said.contains("clients-isolated-on-a-wire"), "{said}");
}

#[test]
fn a_desk_keeps_its_clock_through_the_router_it_goes_out_by() {
    // The world behind a router: in the desk's test, the router booted
    // beside it goes out by its uplink, on which the prober stands as the
    // world -- the router's resolvers and the clocks the desk keeps time
    // from among it -- so that the desk's names and its clock are asked
    // through the router, as a desk's are. Every claim holds on both: the
    // desk's clock synchronised over NTS, which it reached only through the
    // router, and the router's own, through the prober as its world. A merge
    // leaves out what is done to the machines once their claims held, which
    // the other tests of a router and a desk do (Q-189); the release tier does
    // it here as well.
    let at = workspace();
    let project = at.join("behind");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in [
        "atomos.project.yaml",
        "router.atomos.yaml",
        "desk.atomos.yaml",
    ] {
        atomos_testkit::mode::copied(Path::new(BEHIND).join(file), project.join(file))
            .expect("the fixture");
    }
    // The router's clock is served over NTS from the instance's CA (Q-263),
    // whose root the build makes into the vault.
    let vault = project.as_os_str();
    admitted(vault);
    let (said, passed) = atomos_test_told(
        &project,
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--leave-out",
            "breaking",
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(said.matches("Test passed").count(), 2, "{said}");
    assert_eq!(
        held_when_first_told(&said, "time:synchronised"),
        2,
        "both clocks, the desk's through the router:\n{said}"
    );
    // And the desk asks the router's own clock first, over NTS, by its name
    // on the network -- a source the time service can use (Q-243) --
    // trusting the root its build was given; the router answers the desk's
    // name with its lease; the project's tests the desk asks of the router;
    // and the page out in the world it asks through the router, which the
    // world serves.
    for claim in [
        "time:router/lan",
        "time:router_reached/lan",
        "time:nts/lan",
        "trust:root_installed",
        "trust:root_trusted",
        "trust:root_lasts",
        "networks:named/lan",
        "tests:router-serves-nts",
        "tests:router-clock-is-trusted",
        "tests:router-is-named",
        "tests:status-page-answers",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
    assert_eq!(
        held_when_first_told(&said, "networks:way_out/lan"),
        1,
        "the desk's way out, the router's network:\n{said}"
    );
}

#[test]
fn a_desk_trusts_the_instance_s_root_until_its_member_and_link_are_set_aside() {
    // The bundle and the links the trust module writes itself, as Debian's
    // program would (docs/modules/trust.md): the desk of the behind fixture,
    // given the instance's root, trusts it -- every client reads it from the
    // bundle or by its hash -- and its root lasts. Broken, the root's member
    // of the bundle and its link set aside, the root no longer verifies; put
    // back, it does again. Every claim of the desk is broken with it, the
    // router booted beside it; what the network asks of each scan's ports is
    // the other tests' to break (measurement 0073), and what is done to the
    // machine once its claims held as well (Q-189).
    let at = workspace();
    let project = at.join("behind");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in [
        "atomos.project.yaml",
        "router.atomos.yaml",
        "desk.atomos.yaml",
    ] {
        atomos_testkit::mode::copied(Path::new(BEHIND).join(file), project.join(file))
            .expect("the fixture");
    }
    // The root is the instance's CA's, which the build makes into the vault.
    let vault = project.as_os_str();
    admitted(vault);
    let (said, passed) = atomos_test_told(
        &project.join("desk.atomos.yaml"),
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--unbroken",
            FIREWALL_ANSWERS,
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(
        said.matches("Test passed").count(),
        1,
        "the desk's alone:\n{said}"
    );
    let trusted = ["trust:root_trusted", "trust:root_lasts"];
    for claim in trusted {
        assert_eq!(
            held_when_first_told(&said, claim),
            1,
            "{claim} did not hold on the desk:\n{said}"
        );
    }
    broken_and_mended(&said, &trusted);
}

#[test]
fn a_router_lives_some_eight_hours_on_the_virtual_clock_and_every_claim_holds() {
    // The long run (Q-266, docs/planning/the-long-run.md), a test of ageing
    // in the release tier alone (P3, Q-326): the router of the behind fixture,
    // which issues its clock's NTS certificate from the instance's CA, on the
    // virtual clock with its periods short -- its intermediate an hour long
    // -- left to itself for three quarters of an hour of the host's, some
    // eight hours of its own (measurement 0108), and asked every claim
    // again: each intermediate renewed and handed to `atomos-time serve`,
    // which serves it, and nothing else moved.
    if !release_tier() {
        println!(
            "\nskipped: the long run is the release tier's: over an hour, the machine's \
           processor emulated"
        );
        return;
    }
    let at = workspace();
    let project = at.join("behind");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in [
        "atomos.project.yaml",
        "router.atomos.yaml",
        "desk.atomos.yaml",
    ] {
        atomos_testkit::mode::copied(Path::new(BEHIND).join(file), project.join(file))
            .expect("the fixture");
    }
    // The keyring's start says the periods it keeps (REQ-VAULT-147): asked
    // of the router's journal, by the catalogue's identifier, at the
    // priority said of the short periods alone, and by their words.
    let file = project.join("atomos.project.yaml");
    let written = std::fs::read_to_string(&file).expect("the project file");
    let asked = edited(
        &written,
        "\ntests:\n",
        &format!(
            "\ntests:\n  - name: {KEEPS_SHORT_PERIODS}\n    on: router\n    journal: \
             atomos-keyring.service\n    message_id: {}\n    severity: notice\n    contains: \
             the long run's short periods\n",
            KEYRING_PERIODS.id()
        ),
    );
    std::fs::write(&file, asked).expect("the project file");
    let vault = project.as_os_str();
    admitted(vault);
    // Time alone: every other disturbance and the breaking run are the
    // other tests', on the real clock.
    let mut arguments = vec!["--yes", "--leave-out", "breaking"];
    for left in [
        "delay", "loss", "cables", "dhcp", "dns", "disk", "reset", "reboot",
    ] {
        arguments.extend(["--leave-out", left]);
    }
    let (said, passed) = atomos_test_run(
        &project.join("router.atomos.yaml"),
        &at,
        (&arguments, &[PASSPHRASE]),
        "virtual",
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(said.contains("Disturbing passed"), "{said}");
    assert!(
        said.contains("some eight hours of its own passed"),
        "{said}"
    );
    let claim = format!("tests:{KEEPS_SHORT_PERIODS}");
    assert!(
        said.contains(&format!("\u{2713} {claim} [")),
        "{claim} did not hold:\n{said}"
    );
    // And its resources sampled through those hours and judged by their
    // slope (roadmap M0.138), each said with its figures.
    assert!(
        said.contains("resources last thirty days by their slope, 0 exhaust"),
        "{said}"
    );
}

/// The long run's test of the keyring's start entry (REQ-VAULT-147).
const KEEPS_SHORT_PERIODS: &str = "the-keyring-keeps-the-long-run-s-periods";

#[test]
fn two_sites_are_linked_and_the_link_carries_each_to_the_other() {
    // A link between sites, its two ends booted: Berlin's router tested,
    // Hamburg's beside it, the prober each one's provider and the internet
    // between them. Both ends' keys are made into the project's vault at
    // once, by the first build of either end, with the root both routers'
    // clocks are served over NTS from (Q-263); Berlin dials Hamburg at its fixed address, beside the router its
    // provider named, keeps the way open, and the link carries both ways --
    // Hamburg answers Berlin's echo through it, from Berlin's address there.
    // A merge leaves out what is done to the machine once its claims held,
    // which the router's and the desk's own tests do (Q-189); the release tier
    // does it beside the link.
    let at = workspace();
    let project = at.join("linked");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in [
        "atomos.project.yaml",
        "gw-berlin.atomos.yaml",
        "gw-hamburg.atomos.yaml",
    ] {
        atomos_testkit::mode::copied(Path::new(LINKED).join(file), project.join(file))
            .expect("the fixture");
    }
    let vault = project.as_os_str();
    admitted(vault);
    let (said, passed) = atomos_test_told(
        &project.join("gw-berlin.atomos.yaml"),
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--leave-out",
            "breaking",
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    for claim in [
        "links:listens/ber-ham",
        "links:keyed/ber-ham",
        "links:peer/ber-ham",
        "links:routed/ber-ham",
        "firewall:reverse_path/ber-ham",
        "links:carries/ber-ham",
        "vault:holds/wireguard_ber-ham_gw-berlin",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim}:\n{said}"
        );
    }
}

#[test]
fn a_router_goes_out_by_its_next_way_when_the_first_fails_and_by_the_first_again() {
    // Multi-WAN (Q-272): fibre at the fixed address its provider gave it
    // first, LTE behind its carrier's address translation next, the prober
    // both providers and the internet behind them. Once every claim held,
    // the fibre's cable is pulled out: the router's traffic -- a question to
    // the world's resolver, answered -- leaves by LTE within half a minute;
    // plugged back, by the fibre again within a minute; and every claim
    // holds again. A merge leaves out the rest of what is done to a machine,
    // which the router's and the desk's own tests do (Q-189); the release
    // tier does it beside this.
    let at = workspace();
    let project = with_its_vault(
        UPLINKS,
        &["atomos.project.yaml", "router.atomos.yaml"],
        &at.join("uplinks"),
    );
    let (said, passed) = atomos_test_told(
        &project.join("router.atomos.yaml"),
        &at,
        &[
            "--yes",
            "--leave-out",
            "breaking",
            "--leave-out",
            "time",
            "--leave-out",
            "delay",
            "--leave-out",
            "loss",
            "--leave-out",
            "cables",
            "--leave-out",
            "dhcp",
            "--leave-out",
            "dns",
            "--leave-out",
            "disk",
            "--leave-out",
            "reset",
            "--leave-out",
            "reboot",
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(said.contains("Disturbing passed"), "{said}");
    assert!(
        said.contains("its first way out gone and back") && said.contains("out by lte in"),
        "{said}"
    );
    for claim in UPLINKS_CLAIMS {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim}:\n{said}"
        );
    }
}

#[test]
fn a_link_follows_the_dialling_end_to_its_next_way_out_and_back() {
    // A link between sites whose dialling end goes out by two ways (Q-274,
    // Q-272): Berlin's router by its fibre first and by LTE next, Hamburg's
    // beside it at its fixed address. Once every claim held, Berlin's fibre
    // cable is pulled out: Berlin goes out by LTE within half a minute, and
    // the link carries again by it within a minute -- Hamburg takes the
    // address it arrives from, as WireGuard does, nothing dialled again;
    // plugged back, Berlin goes out by the fibre again, and every claim on
    // both ends holds again. A merge leaves out the rest of what is done to a
    // machine (Q-189).
    let at = workspace();
    let project = with_its_vault(
        LINKED_UPLINKS,
        &[
            "atomos.project.yaml",
            "gw-berlin.atomos.yaml",
            "gw-hamburg.atomos.yaml",
        ],
        &at.join("linked"),
    );
    let (said, passed) = atomos_test_told(
        &project.join("gw-berlin.atomos.yaml"),
        &at,
        &[
            "--yes",
            "--leave-out",
            "breaking",
            "--leave-out",
            "time",
            "--leave-out",
            "delay",
            "--leave-out",
            "loss",
            "--leave-out",
            "cables",
            "--leave-out",
            "dhcp",
            "--leave-out",
            "dns",
            "--leave-out",
            "disk",
            "--leave-out",
            "reset",
            "--leave-out",
            "reboot",
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(said.contains("Disturbing passed"), "{said}");
    assert!(
        said.contains("out by lte-ber in") && said.contains("its links carrying again"),
        "{said}"
    );
    for claim in [
        "links:carries/ber-ham",
        "networks:priority/uplink-ber",
        "networks:priority/lte-ber",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim}:\n{said}"
        );
    }
}

/// The device claim, in `said`'s round of claims broken, failed under
/// systemd's driver because the grant was lost when systemd applied the
/// container's scope again -- not at the driver's change, the container's
/// start or k3s's readiness: the claim prints why it failed, alone, after
/// its one-line command (roadmap M11.22).
fn the_grant_was_lost_where_systemd_applied_the_scope(said: &str) {
    let broken = said
        .split_once("each said as it is broken")
        .map_or("", |(_, broken)| broken);
    let granted = broken
        .lines()
        .find(|line| line.contains("\u{2713} k3s:granted_devices ["))
        .unwrap_or_default();
    assert!(
        granted.contains(
            "exited with exit status: 1: the grant was lost after a property of its own unit set"
        ),
        "{granted}"
    );
}

#[test]
fn a_cluster_of_three_servers_is_healthy_and_keeps_its_quorum_when_one_is_gone() {
    // M5.1 (decision 0148): three servers of one site, each a member of the
    // cluster's embedded etcd, its CAs the site's from the vault. The second
    // is the one under test: the first founds the cluster beside it, and it
    // joins. Every claim of k3s holds on it -- its release, its API server
    // ready, its node Ready, the three voters, TLS 1.3 by ML-KEM alone on
    // the API server, the kubelet and etcd's two ports, k3s and its pods in
    // the workload's slice below the base, which serves while k3s is frozen
    // and killed, the kubelet's controllers delegated by systemd alone
    // and its kubelet Ready after a reload -- asked again after each
    // restart of k3s the breakers make and after the reboot -- no
    // namespace labelled below the restricted standard, no object written
    // by hand into a workload's namespace (M5.88), its pods held to its
    // own subnet, its kubelet telling them of atomos's resolver file --
    // naming nobody, as the member asks nobody -- never one k3s's agent
    // writes (roadmap M5.245), a device granted to a container as KubeVirt
    // grants a hotplugged volume kept through what makes systemd apply its
    // units' groups again and a restart of k3s (roadmap M11.22), and how it
    // started, read back from its journal. Then the
    // founder is stopped where it is a minute, and every claim is asked
    // again while it is gone: two of three keep the quorum. Each claim is
    // broken and mended, k3s stopped and started again from its data each
    // time, and the machine rebooted: a member that joined starts again
    // from etcd's data, its authorities as the vault holds them.
    let at = workspace();
    let project = with_its_vault(
        CLUSTER,
        &[
            "atomos.project.yaml",
            "node1.atomos.yaml",
            "node2.atomos.yaml",
            "node3.atomos.yaml",
        ],
        &at.join("cluster"),
    );
    // k3s's binary pinned in the project's lock list as its module pins
    // the release (decision 0148), which its publisher keeps at its
    // address: the first build that wants it fetches it into the store
    // every test shares, and every build after takes it from there.
    pinned_in_its_project(
        (&project, &at.join("cache")),
        &["node1", "node2", "node3"],
        &[PinnedDownload {
            name: atomos_modules::k3s::BINARY_NAME,
            pin: atomos_modulekit::download::Pin {
                url: atomos_modules::k3s::BINARY_URL.to_owned(),
                sha256: atomos_modules::k3s::SHA256.to_owned(),
                size: atomos_modules::k3s::SIZE,
            },
            bytes: None,
        }],
    );
    // Left out besides what a member's world does not have: its links
    // delayed and lossy, which the gateway's test does to a wired machine,
    // and the catalogue of exhaustion attacks, which the flagship's tests
    // ask once for every image -- each a round of every claim again, k3s's
    // among them, past the time a member's test is given.
    let arguments = [
        "--yes",
        "--leave-out",
        "time",
        "--leave-out",
        "cables",
        "--leave-out",
        "disk",
        "--leave-out",
        "reset",
        "--leave-out",
        "delay",
        "--leave-out",
        "loss",
        "--leave-out",
        THE_FLAGSHIP_ATTACKS,
    ];
    let (said, passed) = atomos_test_run(
        &project.join("node2.atomos.yaml"),
        &at,
        (&arguments, &[PASSPHRASE]),
        "real",
    );
    // Everything it said, for whoever reads the run's log.
    println!("{said}");
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(said.contains("Disturbing passed"), "{said}");
    assert!(said.contains("a member of its cluster gone"), "{said}");
    let claims = [
        "k3s:release",
        "k3s:running",
        "k3s:ready",
        "k3s:node",
        "k3s:voters",
        "k3s:memory",
        "k3s:started",
        "k3s:below_the_base",
        "k3s:controllers",
        "k3s:tls/api",
        "k3s:tls/kubelet",
        "k3s:tls/etcd",
        "k3s:tls/etcd_peers",
        "k3s:pod_security_labels",
        "k3s:workload_objects",
        "k3s:pod_sources",
        "k3s:pods_resolver",
        "k3s:granted_devices",
        "storage:owned/var/lib/rancher/k3s",
    ];
    for claim in claims {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim}:\n{said}"
        );
    }
    // Each claim of the running cluster broken -- k3s stopped, the labels'
    // or the workload objects' policy bound to warn alone, the pods' set
    // emptied, the kubelet started without atomos's resolver file, or k3s
    // put back on systemd's driver -- asked failing, and mended: k3s
    // started again, from etcd's data, the policy bound to refuse, the set
    // loaded again, the configuration put back, or k3s on its own driver
    // again.
    broken_and_mended(
        &said,
        &[
            "k3s:running",
            "k3s:ready",
            "k3s:node",
            "k3s:voters",
            "k3s:below_the_base",
            "k3s:controllers",
            "k3s:tls/api",
            "k3s:tls/etcd",
            "k3s:pod_security_labels",
            "k3s:workload_objects",
            "k3s:pod_sources",
            "k3s:pods_resolver",
            "k3s:granted_devices",
        ],
    );
    the_grant_was_lost_where_systemd_applied_the_scope(&said);
    // And rebooted: the member that joined starts again from etcd's data,
    // and every claim holds after.
    assert!(said.contains("rebooted"), "{said}");
}

#[test]
fn a_class_is_tested_as_two_devices_that_keep_out_of_each_other_s_way() {
    // A class as a sample of two: a desk of the class tested by its file,
    // the router booted beside it, and another desk of the same image booted
    // before it. Each names itself at boot from its machine ID (Q-273), and
    // the router hands each an address and answers each by the name its
    // lease carries. The prober finds both by their cards and asks the
    // router the name of each address: two names, and neither missing --
    // a name both had would be the last lease's, and the other desk's
    // address would be answered by none, whichever asked first.
    let at = workspace();
    // The router's clock is served over NTS from the instance's CA (Q-263).
    let project = with_its_vault(
        SAMPLED,
        &[
            "atomos.project.yaml",
            "router.atomos.yaml",
            "desk.atomos.yaml",
        ],
        &at.join("sampled"),
    );
    // A degraded link's rounds are the project test's to prove
    // (`atomos_test_boots_a_project_s_machines_beside_each_other`): here what
    // is asked is that two devices of a class keep out of each other's way.
    let (said, passed) = atomos_test_told(
        &project.join("desk.atomos.yaml"),
        &at,
        &[
            "--yes",
            "--leave-out",
            "breaking",
            "--leave-out",
            "delay",
            "--leave-out",
            "loss",
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(
        said.matches("Test passed").count(),
        1,
        "the desk's alone:\n{said}"
    );
    assert!(
        !said.contains("one device of the class is booted, not two"),
        "both desks were booted:\n{said}"
    );
    for claim in [
        // Its name, of its class's and its machine ID.
        "system:hostname/live",
        // That name answered with its own address by the router, the other
        // desk beside it.
        "networks:named/lan",
        // And the two desks told apart by the router, asked from the
        // network.
        "networks:apart/lan",
        // And from the network, by the prober, which found it by its card.
        "ssh:closed/lan",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim}:\n{said}"
        );
    }
}

// --- the manual --------------------------------------------------------------

#[test]
fn every_page_of_the_manual_with_steps_for_stage_3_is_followed_as_written() {
    // Each page whose transcripts build or boot, every transcript of it in
    // its order, each command as the page writes it (decision 0072).
    every_page_followed();
}

/// That `why`, the end of a plan's "2 at once could need ...", names more
/// than this machine had: memory beyond what was free (`20.0 GiB, and 18.0
/// GiB is free`) or processors beyond those idle (`8 processors, and 7 of
/// the 64 are idle`) -- each as said, rounded to its tenth, never less.
fn more_than_there_is(why: &str) {
    if let Some((need, idle)) = why.split_once(" processors, and ") {
        let need: u64 = need.parse().unwrap_or_else(|_| panic!("{why}"));
        let (idle, _) = idle
            .split_once(" of the ")
            .unwrap_or_else(|| panic!("{why}"));
        let idle: u64 = idle.parse().unwrap_or_else(|_| panic!("{why}"));
        assert!(need > idle, "{why}");
        return;
    }
    let (need, free) = why
        .strip_suffix(" is free")
        .and_then(|why| why.split_once(", and "))
        .unwrap_or_else(|| panic!("neither memory nor processors: {why}"));
    let tenths = |said: &str| {
        let (number, unit) = said.split_once(' ').unwrap_or_else(|| panic!("{why}"));
        let (whole, tenth) = number.split_once('.').unwrap_or((number, "0"));
        let tenths: u128 = format!("{whole}{tenth}")
            .parse()
            .unwrap_or_else(|_| panic!("{why}"));
        let power = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]
            .iter()
            .position(|known| *known == unit)
            .unwrap_or_else(|| panic!("{why}"));
        tenths * 1024_u128.pow(u32::try_from(power).expect("a few"))
    };
    assert!(tenths(need) >= tenths(free), "{why}");
}
