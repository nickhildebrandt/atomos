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
// The SSH host key of a machine whose vault keeps none, sealed to its TPM
// across reboots, another TPM and none (decision 0065).
#[path = "qemu/sealed.rs"]
mod sealed;
// A kernel that panics, read back at the next start, and not once pstore is off (decision 0250).
#[path = "qemu/crashed.rs"]
mod crashed;
// A person's desktop session: its start from power-on (decision 0269), a timer
// waking the suspended machine (0138), sound through a card (0220).
#[path = "qemu/desktop_session.rs"]
mod desktop_session;

// The project's SSH host certificates: a machine taken by its certificate,
// re-keyed too, and refused foreign or revoked (decision 0268).
#[path = "qemu/certified.rs"]
mod certified;
// The vault a machine's TPM opens: staged, sealed in full at the first
// start, opened by each version pushed after, and shut by another Secure
// Boot state (decision 0258).
#[path = "qemu/vault_sealed.rs"]
mod vault_sealed;

// The serial line's password agent, asked under its confinement (Q-115).
#[path = "qemu/asked.rs"]
mod asked;

// The hardware harness's rollback trial: a counted boot entry that cannot
// start, counted off and fallen back from by itself (decisions 0263, 0102).
#[path = "qemu/rollback.rs"]
mod rollback;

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

// The flagship built twice, one file byte for byte (§13).
#[path = "qemu/reproduced.rs"]
mod reproduced;
// Every example built again from its cache, where it was built and from a
// fresh checkout: no step runs (M15.90).
#[path = "qemu/warmed.rs"]
mod warmed;
// A machine something shows on the screen of, tested with a screen (M0.190).
#[path = "qemu/screen.rs"]
mod screen;
// Every topology of the protection matrix booted, by construction (Q-494).
#[path = "qemu/protection.rs"]
mod protection;
// An application asked as its people ask it, by a request, a node of its
// JSON answer, its certificate's horizon and its journal (roadmap M3.150).
#[path = "qemu/applied.rs"]
mod applied;

// Two machines of one project, one build of everything they share
// (decision 0318).
#[path = "qemu/carried.rs"]
mod carried;

// A router that serves its network in a world the test serves.
#[path = "qemu/routed.rs"]
mod routed;
// The names a router answers of its neighbour, broken from its network
// (round 15, Q-230).
#[path = "qemu/answered.rs"]
mod answered;
// The same router measured in the real world (measurement 0176), behind the
// `real-world` feature.
#[path = "qemu/real_world.rs"]
mod real_world;
// A server behind somebody else's router asks the resolvers it names
// through its own (M3.188).
#[path = "qemu/resolving.rs"]
mod resolving;
// A hub on real ZFS pulls the machine beside it, which restores from it
// (Q-454).
#[path = "qemu/backed_up.rs"]
mod backed_up;
// Realtime scheduling, the sound server's alone (decision 0253).
#[path = "qemu/realtime.rs"]
mod realtime;
// The Management Plane's machine below its floor and on it (Q-513).
#[path = "qemu/plane_floor.rs"]
mod plane_floor;

use std::path::Path;
use std::time::Duration;

use atomos_hardware::level::BASELINE;
use atomos_provider_simulator::Proof;
use atomos_qemu::machine::{self, Card, Display, Handed, Network, Processor};
use atomos_testkit::qemu::{
    self, Machine, NETWORK_CARD, booted_from, card, credential, described, enclosing, plain,
    user_network, workspace,
};
use atomos_testkit::served::Served;
use atomos_testkit::timeout::Timeout;

use acceptance::atomos_test::{
    DIALLING_CONFIGURATION, FIREWALL_ANSWERS, KEPT_TESTS, LOSES_ITS_POWER, TESTED_CONFIGURATION,
    atomos_test, atomos_test_run, atomos_test_told, broken_and_mended, declined_for, every_report,
    held_through_a_degraded_link, held_when_first_told, hung_up, its_mounts_held, left_unbroken,
    names_in, not_asked, provider_saw, release_tier, reported_alike,
    tested_elsewhere_it_places_nothing, the_prober_held_its_own_claims,
    zfs_loaded_under_secure_boot,
};
use acceptance::booted::{
    beside_its_own, claim_held, every_claim_it_makes_about_itself, hashed_by, it_handed_over,
    nothing_failed_to_start, pool_disks, pool_listed, reported, tail, the_best_sha256_of,
    the_host_s_flags_without, the_system_came_up,
};
use acceptance::building::{
    SIGNED_CONFIGURATION, Starting, after_staging, around, atomos_build,
    build_for_with_its_compositor, build_from, build_the_image, built, built_answering,
    created_on_its_member, enrolled_firmware, flagship_bound, flagship_staged, its_raw_disk,
    listed_on, on_its_floor, output, shipped, signed_as_built, signing_keys, started_from,
    tampered_copy, wire,
};
use acceptance::desktop::{
    a_desktop_built, a_desktop_machine, a_desktop_started, an_alarm_opens_the_clocks, dmabuf_line,
    every_app_draws, her_settings_for_the_pictures, hostile_clients_end_alone, its_hardware,
    served, spread, timed_by_fences,
};
use acceptance::help::the_manual_and_its_browser_answered;
use acceptance::kept::{
    KEPT_CLAIMS, agent_and_sshd_after, host_keys_at, kept_in_its_project, machine_id, said_times,
    vault_secret, with_ssh_forwarded,
};
use acceptance::kiosk::{
    ELSEWHERE, IN_ITS_LANGUAGE, ON_ITS_KEYBOARD, PAGE, REFUSED_A_DEVICE, SECURE, Secure,
    it_goes_only_where_it_may, kiosk_configuration, nothing_of_it_is_an_x_server, on_the_screen,
};
use acceptance::login::{
    a_machine_of_its_project_to_log_in_to, a_machine_to_log_in_to, logged_in, logged_in_as,
};
use acceptance::manual::every_page_followed;
use acceptance::mirrored::a_mirror_absent_a_member_and_back;
use acceptance::pooled::{
    keeps_its_journal_on_the_pool_across_a_restart,
    kept_as_its_own_after_a_reboot_asked_while_it_is_created, loads_the_openzfs_its_build_signed,
};
use acceptance::portal::only_the_portal_takes_a_picture;
use acceptance::prober::{
    GATEWAY_WIRES, PROBER_CONFIGURATION, gateway_as_it_ships, gateway_with_wireguard,
    handed_to_the_prober, the_prober_asked_every_one,
};
use acceptance::projects::{
    APART, BEHIND, LINKED, LINKED_UPLINKS, NEIGHBOURS, PLACED, SAMPLED, UPLINKS, UPLINKS_CLAIMS,
    with_a_test_of_its_own, with_its_vault, with_its_vault_one_named_again,
};
use acceptance::record::every_file_is_the_one_the_record_names;
use acceptance::rights::{DIAGNOSTICS, PRINCIPAL_CLAIMS, admitted_to_diagnose, refused_by_key};
use acceptance::settings::the_settings_show_the_sound_card;
use acceptance::slots::on_the_esp;
use acceptance::threats::{kept_through_a_reboot, refused_and_let_through};
use acceptance::transfer::text_passes_between_two_apps;
use acceptance::variants::{VARIANTS_AT_ONCE, booted, to_boot};
use acceptance::vaulted::{
    BEHIND_THE_PROVIDER, OPERATORS_TESTS_OF_THE_CLOCK, PASSPHRASE, RADIO_CONFIGURATION,
    VAULTED_CLAIMS, admitted, atomos_typed, its_provider, named, the_sensor_is_handed_its_file,
    the_vaulted_machine_as_atomos_test_tests_it, vaulted, vaulted_built, vaulted_card,
    vaulted_office,
};
use acceptance::vm::{
    alone_in_a_project, assembled, broken_again, changed_in_its_project, root_logs_in,
};
use common::fixtures::edited;

#[test]
fn a_configuration_s_recipes_alone_are_said_of_a_cache_that_holds_them_as_the_page_shows() {
    acceptance::recipes::said_as_the_page_shows(&workspace());
}

#[test]
fn a_configuration_becomes_a_machine_that_starts() {
    starts_with_every_claim_held(&workspace(), Processor::Newest);
}

#[test]
fn a_configuration_becomes_a_machine_that_starts_on_the_oldest_processor_atomos_supports() {
    // Decision 0301: the oldest processor of the baseline with AES-NI --
    // QEMU's Haswell for x86-64-v3, without AVX-512, the SHA extensions or
    // VAES -- boots the image every program of which atomos compiled, and
    // every claim holds there: what a library chooses at start for those
    // takes its fallback, and an AVX-512 instruction outside such a choice
    // would fault in it.
    starts_with_every_claim_held(&workspace(), Processor::Model(BASELINE.oldest_model()));
}

/// The gateway's configuration, built in `at`, installed on its disks and
/// started on a machine of `processor`: it hands over, creates its pool and
/// holds every claim it makes about itself.
fn starts_with_every_claim_held(at: &Path, processor: Processor) {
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
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), at),
        at,
        &machine::Machine {
            processor,
            disks: beside_its_own(&disk, &members),
            credentials: vec![flagship_staged(at)],
            ..described(at)
        },
    );
    // Long enough for firmware to read a hundred and eighty megabytes off an
    // emulated disk and for systemd to finish, twice -- the start the
    // stand-in stages in, and the one after; short enough that a hang is a
    // failed test rather than a stopped pipeline.
    //
    // Without the terminal's own half of it: a boot is coloured, and a test
    // asserting on a sentence with escape sequences in the middle of it is a
    // test about a terminal.
    let started = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration() * 2,
    ));
    let said = after_staging(&started);

    it_handed_over(said);
    the_system_came_up(said);
    // Its system hashed by the processor's own instructions (roadmap
    // M15.87): the host's, as KVM gives them.
    hashed_by(said, the_best_sha256_of(&the_host_s_flags_without(&[])));
    // At its first start, the one the stand-in staged in.
    assert!(
        started.contains("creating the pool system on mirror "),
        "the pool was not created on its two disks:\n{}",
        tail(&started)
    );
    // Handed its own passphrase as a file's path alone, and built with the
    // project's typed: neither, nor the ISP's password, said on its
    // console.
    let own = vault_secret(&at.join("office"), "passphrase_gw01");
    assert!(
        ![own.as_str(), PASSPHRASE, "the ISP's password"]
            .iter()
            .any(|secret| started.contains(secret)),
        "a secret was said on the console"
    );
    // What a machine built without its settings shows alone: its pool, its
    // journal on it, and its vault opened by its TPM. Every claim it makes
    // is judged where its networks are bound and its world stands around
    // it, as `atomos test` judges them
    // (`the_flagship_bound_by_atomos_test_holds_every_claim`): a network's
    // claims need its keyfile, which only the settings write (Q-052), and
    // the clock that judges a version needs a network to reach.
    for claim in [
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
    ] {
        assert!(
            reported(said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(said)
        );
    }
    // Nothing failed to start at either start: the one the stand-in staged
    // in, whose reboot may come while the pool is created, and the one
    // after.
    nothing_failed_to_start(&started);
}

// --- a desktop session --------------------------------------------------------

#[test]
fn a_desktop_app_keeps_a_secret_that_no_monitor_of_the_session_bus_reads() {
    // Decision 0242: ada keeps a secret with secret-tool, libsecret's, and
    // reads it back, while a capture of her session bus records it all;
    // the secret is in none of it, and its attribute is (the control).
    use acceptance::alarms::a_desktop_to_log_in_to;
    use acceptance::secrets::a_secret_is_kept_and_read_and_never_seen_on_the_bus;

    let at = workspace();
    a_secret_is_kept_and_read_and_never_seen_on_the_bus(&a_desktop_to_log_in_to(&at));
}

#[test]
fn a_desktop_machine_keeps_its_person_s_session_when_logins_fill_its_memory() {
    // Q-229 on a machine with a desktop session (measurement 0193): the
    // person's session is the machine's work, so every login together may
    // hold all but the services' floor -- three fifths in memory and three
    // twentieths more in compressed swap -- where a quarter starved it, and
    // the services are guaranteed their share of the floor. With the
    // compositor and every app running: an SSH login of the person's own
    // that fills its /tmp, /var/tmp and /dev/shm is killed at its fifth,
    // inside its own scope, and the session keeps every process; a second
    // account's service manager that runs more than its account may hold is
    // killed at its account's own bound, the session untouched; then a
    // program of the session that grows past everything the logins may hold
    // goes to swap first and is killed at the logins' bound, alone -- the
    // compositor, every app and every service untouched -- and every claim
    // of the machine holds again.
    use acceptance::desktop_memory::{
        a_login_that_fills_memory_leaves_the_session,
        a_program_of_the_session_meets_the_logins_bound, a_second_account_meets_its_own_bound,
    };

    let at = workspace();
    let (mut machine, port, key) = a_desktop_machine(&at);
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    it_handed_over(&said);
    for claim in [
        "memory:logins/each",
        "memory:logins/bounded",
        "memory:logins/swap",
        "memory:logins/protected",
        "memory:services/guaranteed",
        "memory:services/survivors",
        "memory:logins/account",
        "memory:desktop/ada",
    ] {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
    every_claim_it_makes_about_itself(&said, &[], 30);
    let root = at.join("keys/ssh-root");
    a_login_that_fills_memory_leaves_the_session(&machine, port, (&key, &root));
    a_second_account_meets_its_own_bound(&machine, port, (&key, &root));
    a_program_of_the_session_meets_the_logins_bound(&machine, port, (&key, &root));
    let again = plain(&machine.ask_again(Timeout::Scenario.duration()));
    every_claim_it_makes_about_itself(&again, &[], 30);
}

#[test]
fn a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws() {
    // A desktop machine as its person finds it (M12.1): under Secure Boot,
    // straight into ada's session -- the session's unit logs her in on the
    // first console and runs the compositor, which serves on the screen, the
    // time it took said and measured apart (measurement 0208) -- and every
    // app of the kit draws its window there, each held alone on the screen
    // to its reference picture, with ada's settings that make each draw one
    // picture at any moment set first. And what F1 opens (M12.16): the
    // atomos Manual's HTML at /usr/share/doc/atomos/html, claimed whole by
    // the machine itself -- every page of its desktop part, what it loads
    // and links to, its search index -- and a page handed to the desktop
    // opening in Chromium, as GIO resolves it. And an alarm
    // rung with the Clocks closed opens them, as no notification server
    // runs yet (the stand-in for M22.12). The compositor's privileged
    // interfaces on ada's bus (decision 0219): a call from a login refused,
    // and the portal's installed unit given its picture, which flashes. The
    // Settings' Sound page shows the machine's sound card (M22.75). Booted
    // once more, each claim is broken: a page moved aside, the browser's
    // program moved aside. And before the apps draw, hostile clients of the
    // compositor (M22.8): one that floods it and one past its objects, each
    // ended alone, the compositor built to unwind serving on with the apps
    // on the screen -- every app then still running and drawing its picture.
    // Text passes from the Calculator to the Text Editor (M22.5, D-10):
    // copied and pasted, pasted from the primary selection by the middle
    // button, and dragged and dropped.
    // And through all of it no process killed for its memory, the memory's
    // pressure read out (Q-229, measurement 0193). Before the hostile
    // clients, ada logs out with every app open and is logged in again
    // (M0.200): her session ends cleanly, and every step after is of the
    // second login.
    let at = workspace();
    let (mut machine, port, key) = a_desktop_machine(&at);
    let powered_on = std::time::Instant::now();
    acceptance::building::say_what_was_built(&at);
    // The time is said for the reader of the run, and judged by nothing:
    // what a person waits is measured on a quiet machine (CONTRIBUTING.md
    // §5d rule 45), and this test shares its machine.
    let after = served(&machine);
    // From power-on to the first app's window, read from the screen only
    // once the compositor serves, so as not to slow the start measured
    // above: what the kiosk's power-on time is compared with.
    let first_app = acceptance::desktop::first_app_frame(&machine, powered_on, after);
    println!("the compositor served {after:?} after the kernel started");
    println!("the first app's window: {first_app:?} after power-on");
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    // linux-dmabuf served at version 5, naming the device the compositor
    // draws on: bochs-drm's card0, 226:0, which has no render node -- so
    // Mesa's Wayland platform in each app finds none to draw on, starts
    // again in software and draws into shared memory, and every app draws
    // as before (`every_app_draws`).
    let dmabuf = dmabuf_line(&said);
    assert!(
        dmabuf.starts_with("DMA-BUF buffers are served (zwp_linux_dmabuf_v1 version 5): ")
            && dmabuf.ends_with(" formats and modifiers, sampled on the DRM device 226:0"),
        "{dmabuf}"
    );
    // Its frames are timed by their buffers' fences (M22.241): read at each
    // flip, the end of each frame's drawing is the frame clock's.
    timed_by_fences(&said);
    it_handed_over(&said);
    // A machine with a session for people never carries the kiosk's login
    // (M22.15): its unit is no unit systemd knows, held by the machine itself.
    let no_kiosk = reported(&said)
        .into_iter()
        .find(|line| line.starts_with("TESTD ok desktop:no-kiosk "))
        .unwrap_or_else(|| panic!("desktop:no-kiosk was not held:\n{}", tail(&said)));
    println!("{no_kiosk}");
    the_manual_and_its_browser_answered(&said);
    every_claim_it_makes_about_itself(&said, &[], 30);
    nothing_failed_to_start(&said);
    // A logout (M0.200): ada logs out with every app open, the compositor
    // ends cleanly and leaves nothing, and she is logged in again -- every
    // step after this one is of that second login.
    acceptance::desktop_logout::the_person_logs_out_and_back_in(
        &machine,
        port,
        (&key, &at.join("keys/ssh-root")),
        &at,
    );
    her_settings_for_the_pictures(&machine, port, &key);
    hostile_clients_end_alone(&machine, port, &key, &at);
    every_app_draws(&machine, port, &key);
    an_alarm_opens_the_clocks(&machine, port, &key);
    acceptance::desktop::the_overview_and_the_switcher(&machine, port, &key);
    text_passes_between_two_apps(&machine, port, &key);
    acceptance::desktop::a_file_opened_in_files_opens_in_its_app(&machine, port, &key);
    let pictures = Path::new(env!("CARGO_TARGET_TMPDIR")).join("qemu-capture");
    only_the_portal_takes_a_picture(&machine, port, (&key, &at.join("keys/ssh-root")), &pictures);
    the_settings_show_the_sound_card(&machine, port, &key);
    // The session's work thrashed nothing out of memory (measurement 0193).
    acceptance::desktop_memory::nothing_was_killed_for_memory(
        &machine,
        port,
        &at.join("keys/ssh-root"),
        "after the session's work",
    );
    nothing_failed_to_start(&plain(&machine.said()));
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));

    // Booted once more, made to break what it claims (Q-230).
    broken_again(
        &its_raw_disk(&at),
        its_hardware(&at, Network::User { forwards: vec![] }),
        &at,
    );
}

/// How many machines the measurement of the desktop's time to serve
/// starts, each twice: the fewest whose 90th percentile has an upper bound
/// at 95 % confidence from the order statistics alone -- the largest of n
/// times lies above the distribution's 90th percentile with probability
/// 1 - 0.9^n, at least 97.5 % from n = 36 on (0.9775; 0.97497 at 35, the
/// count measurement 0208's runs started, whose upper bounds come from the
/// runs taken together).
const SERVED_MACHINES: usize = 36;

/// The most the host's processors may have been wanted, in per cent of the
/// ten seconds before a boot's time is read -- the kernel's `some` pressure,
/// about the boot's own span -- for the boot to count as one on a quiet
/// machine (CONTRIBUTING.md §5d rule 45). Measurement 0208's first run, on
/// a build VM other lanes came to: every boot below it served within 6.97
/// to 9.15 s, those above it within 7.98 to 17.62 s, the time rising with
/// the pressure (Spearman's rho 0.86 over its 70 boots).
const QUIET_PRESSURE: f64 = 5.0;

#[test]
#[ignore = "a measurement: run it with --ignored when the desktop's time to serve is in question, on a build VM reserved for it, never the release lane's (measurement 0208)"]
fn the_desktop_s_time_from_the_kernel_s_start_to_the_compositor_serving() {
    // Measurement 0208 (CONTRIBUTING.md §5d rule 45): what a person waits
    // from the kernel's start to the desktop -- the compositor serving on
    // the screen, by the kernel's stamp of its line -- on the desktop test's
    // image and hardware, started as it starts them. Each of SERVED_MACHINES
    // machines starts from a copy of the built disk, the first time, as the
    // desktop test starts it, and again, as its person starts it every day:
    // the disk and the TPM as the first start left them, the firmware's
    // variables made anew, as at every start of a test's machine.
    // Each boot is said with its slowest stretch and the load it met, and
    // the run ends with each kind's spread, of every boot and of those on a
    // quiet host (QUIET_PRESSURE): a machine's own time told from the
    // host's, also where a build VM reserved for it was shared after all. A
    // compositor that never
    // serves fails it, at the liveness bound the desktop test waits by.
    use atomos_testkit::contention::Contention;
    let at = workspace();
    a_desktop_built(&at);
    let (mut first, mut again) = (Vec::new(), Vec::new());
    for number in 1..=SERVED_MACHINES {
        let one = at.join(format!("machine-{number}"));
        std::fs::create_dir(&one).expect("a directory of the machine's own");
        std::fs::copy(started_from(&at), started_from(&one))
            .expect("a copy of the disk not yet started from");
        for (boot, boots) in [("the first time", &mut first), ("again", &mut again)] {
            let (mut machine, _) = a_desktop_started(&at, &one);
            let took = served(&machine);
            let met = Contention::now();
            let stretch = atomos_testkit::timed::slowest(&plain(&machine.said()), took)
                .map_or_else(|| "none".to_owned(), |stretch| stretch.to_string());
            println!(
                "machine {number}, started {boot}: the compositor served {took:?} after the \
                 kernel started\n  its slowest stretch: {stretch}\n  the load it met: {met}"
            );
            boots.push((took, met));
            machine
                .power_off(Timeout::Boot.duration())
                .unwrap_or_else(|why| panic!("{why}"));
        }
        std::fs::remove_dir_all(&one).expect("the machine's directory, removed");
    }
    for (kind, boots) in [("the first time", &first), ("again", &again)] {
        let times: Vec<Duration> = boots.iter().map(|(took, _)| *took).collect();
        let quiet: Vec<Duration> = boots
            .iter()
            .filter(|(_, met)| {
                met.processors
                    .is_some_and(|processors| processors.ten < QUIET_PRESSURE)
            })
            .map(|(took, _)| *took)
            .collect();
        println!(
            "started {kind}: {}\n  of them on a quiet host, its processors wanted less than \
             {QUIET_PRESSURE} % of the last 10 s: {}",
            spread(&times),
            spread(&quiet)
        );
    }
}

// --- a kiosk ------------------------------------------------------------------

#[test]
fn a_kiosk_starts_from_its_disk_into_the_page_it_shows() {
    // The kiosk example end to end, an installed machine as every one is
    // (decision 0063): the configuration becomes a UKI signed with the
    // project's db key and its system in a slot, on a disk; a PC with a TPM
    // and a screen, on firmware that enrols the key, starts it under Secure
    // Boot, answers its own claims, and shows its page on its screen, in its
    // language and typed on its keyboard (Q-109).
    let at = workspace();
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

    // Bound to its one card, whose wiring is known when it is built (Q-052).
    let image = build_for_with_its_compositor(
        &at,
        configuration.to_str().expect("a path that is text"),
        &format!(
            "hostname: kiosk01\nnetworks:\n  - network: office\n    socket: \
             {NETWORK_CARD}\n    tagged: false\n"
        ),
    );
    assert_eq!(&image[..2], b"MZ", "what came out is a PE image");
    nothing_of_it_is_an_x_server(&at);

    let disk = at.join("kiosk.qcow2");
    around(&disk, &image, &[], Starting::Built(&output(&at, "efi")));
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            disks: vec![booted_from(&disk)],
            cards: vec![card(NETWORK_CARD, None, user_network())],
            display: Display::for_screen(true),
            ..described(&at)
        },
    );
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));

    it_handed_over(&said);
    for what in [
        "Secure boot enabled",
        "Welcome to Display in the entrance hall!",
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
    every_claim_it_makes_about_itself(&said, &[], 40);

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
}

#[test]
fn a_kiosk_shows_its_one_program_full_screen_and_lets_nobody_out() {
    // The atomos Desktop's kiosk profile (M22.15; the owner, 2026-12-22):
    // the minimal image -- the desktop's compositor alone, one program, what
    // both run on -- started from its disk with a screen. It shows the
    // program from edge to edge with nothing of the shell running and no
    // socket another client could reach the screen by; no chord that leaves
    // a desktop leaves it; the administrator's chord switches to the second
    // console; the program killed comes back, started again by its unit;
    // the program, an account of its own in a PID namespace of its own,
    // can neither stop the compositor nor end its session; the compositor
    // killed comes back with its program, and so does a compositor stopped,
    // by systemd's watchdog; and the screen blanks when it is told to and
    // wakes to a key. How long
    // its first frame took, from the kernel's start and from power-on, and
    // how large the image is, said for the report.
    use acceptance::kiosk_session::{
        a_compositor_killed_comes_back, a_kiosk_of_one_program, a_program_killed_comes_back,
        a_stalled_compositor_comes_back, first_frame, it_came_up, no_key_leads_out,
        nothing_but_the_program, reachable, running, the_administrator_s_key_leads_to_the_console,
        the_program_cannot_reach_the_compositor, the_program_fills_the_screen,
        the_screen_blanks_and_wakes,
    };
    let at = workspace();
    let kiosk = a_kiosk_of_one_program(&at);
    let (kernel, power) = first_frame(&kiosk);
    println!(
        "the program's first frame: {kernel:?} after the kernel started, {power:?} after \
         power-on"
    );
    reachable(&kiosk);
    it_came_up(&kiosk);
    the_program_fills_the_screen(&kiosk, "the kiosk as it starts");
    let now = running(&kiosk);
    assert_eq!(now.console, "tty1", "{now:?}");
    nothing_but_the_program(&kiosk, &now);
    no_key_leads_out(&kiosk, &now);
    the_administrator_s_key_leads_to_the_console(&kiosk, &now);
    a_program_killed_comes_back(&kiosk, &now);
    let now = running(&kiosk);
    the_program_cannot_reach_the_compositor(&kiosk, &now);
    let now = a_compositor_killed_comes_back(&kiosk, &now);
    let now = a_stalled_compositor_comes_back(&kiosk, &now);
    the_screen_blanks_and_wakes(&kiosk, &now);
}

#[test]
fn a_session_s_processes_live_in_logind_s_scope() {
    // DQ-3: a system service with `User=` and `PAMName=` -- the kiosk, whose
    // `pam_systemd` opens a logind session for it. Where its processes live
    // in the cgroup tree, what logind records of the session, and whether
    // its own user may make a cgroup below the session's scope: read from
    // the booted kiosk and printed, logind's records and the scope's
    // processes copied beside it.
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
    let found = atomos_peer::judged_session_process(uid, leader, &roots, &[kiosk])
        .expect("the leader in its session");
    assert!(found.leader && found.kind == 0, "{found:?}");
    let started = atomos_peer::judged_session_process(uid, other, &roots, &[kiosk])
        .expect("a process of the session");
    assert!(!started.leader, "{started:?}");
    assert!(matches!(
        atomos_peer::judged_session_process(uid + 1, leader, &roots, &[kiosk]),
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
    // The login daemon answers no kiosk: its sessions are the greeter's and
    // the desktop's, by class and PAM service.
    assert!(matches!(
        atomos_peer::judged_session_process(uid, leader, &roots, &atomos_login::caller::SESSIONS),
        Err(atomos_peer::Refusal::Sessionless { .. })
    ));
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
    atomos_typed(
        &[
            "vault".as_ref(),
            "set".as_ref(),
            named,
            "shop-wifi".as_ref(),
        ],
        &[PASSPHRASE, "the shop floor's passphrase"],
    );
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
    assert!(said.contains("Not asked  0"), "{said}");
    // On its radio, as it ships; joined with the vault's passphrase; its
    // supplicant confined; told its country; and asked from the WLAN as
    // from any network.
    for claim in [
        "networks:on_port/shop",
        "networks:up/shop",
        "networks:secret_from_vault/shop",
        "hardening:confined/wpa_supplicant.service",
        "hardware:wifi/country",
        "ssh:closed/shop",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
}

#[test]
fn a_virtual_machine_opens_its_vault_from_its_hypervisor() {
    // Q-115, Q-120, Q-123 on a booted machine: the image carries the vault,
    // the hypervisor hands the machine its passphrase as the credential
    // `atomos.vault`, and the keyring opens the vault and holds it before
    // NetworkManager starts. With a credential that does not open it, the
    // machine stops and says why -- never a way around it.
    let at = workspace();
    // With the operator's own tests, which `atomos test` asks below: one
    // project and one build for both, so that the test's build is the
    // cache's.
    let configuration = vaulted(&at, |fixture| fixture + OPERATORS_TESTS_OF_THE_CLOCK);
    let own = vaulted_built(&at, &configuration);
    the_sensor_is_handed_its_file(&at);
    its_raw_disk(&at);

    let provider = its_provider(&at, Proof::Pap);
    let behind_the_provider = named(BEHIND_THE_PROVIDER);
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &on_its_floor(
            &at,
            machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                disks: vec![booted_from(&started_from(&at))],
                cards: vec![
                    Card {
                        network: provider.card().clone(),
                        ..vaulted_card()
                    },
                    vaulted_office(),
                ],
                credentials: std::iter::once(credential("atomos.vault", &own))
                    .chain(qemu::failing(&behind_the_provider))
                    .collect(),
                ..described(&at)
            },
        ),
    );
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
    it_handed_over(&said);
    for claim in VAULTED_CLAIMS {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
    let failures: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("Failed to start") && !line.contains("atomos-testd"))
        .collect();
    assert!(
        failures.is_empty(),
        "something failed to start: {failures:?}"
    );
    every_claim_it_makes_about_itself(&said, BEHIND_THE_PROVIDER, 20);
    assert!(
        !said.contains("the ISP's password"),
        "the secret itself reached the console"
    );
    let seen = provider.seen();
    assert!(
        seen.iter().any(|step| step == "PAP accepted"),
        "the provider let nobody in: {seen:?}"
    );
    built_without_an_ordering_cycle(&said);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));

    // The same disk, and a credential that is not the passphrase.
    let wrong = at.join("wrong");
    std::fs::create_dir_all(&wrong).expect("a directory for the second machine");
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &wrong),
        &wrong,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&started_from(&at))],
            cards: vec![vaulted_card()],
            credentials: vec![credential("atomos.vault", "not the passphrase")],
            ..described(&wrong)
        },
    );
    let said = plain(&machine.until(
        &[
            "atomos-keyring: the vault does not open",
            "reboot: System halted",
        ],
        Timeout::Boot.duration(),
    ));
    assert!(
        !said.contains("TESTD summary"),
        "a machine whose vault did not open went on to answer its claims:\n{}",
        tail(&said)
    );
    // The reason, as a person at the console reads it: the line's priority
    // is the journal's to keep, not the screen's to show.
    assert!(
        said.lines()
            .any(|line| line.contains("atomos-keyring: the vault does not open"))
            && !said.contains("<2>atomos-keyring"),
        "{}",
        tail(&said)
    );
    // Halted, it holds its memory until it is gone: gone before the test
    // boots two more.
    drop(machine);

    the_vaulted_machine_as_atomos_test_tests_it(&at, &configuration);
}

/// What the vaulted machine `said` as it booted holds no ordering cycle:
/// systemd built the boot's transaction over the image's own units -- the
/// keyring after the system bus and before `network-pre.target` among them
/// -- without deleting a job to break one, which it says on the console
/// (`systemd.journald.forward_to_console=1`) as "Found ordering cycle". That
/// the directive is in force on the machine is the claim
/// `vault:ordered_after_the_bus`, read back from its systemd; that it is
/// written is the keyring module's goldens'. The order the units then started
/// or stopped in is not asserted: the socket starts the bus long before the
/// keyring is ready, so chance would give it too.
fn built_without_an_ordering_cycle(said: &str) {
    let cycles: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("ordering cycle"))
        .collect();
    assert_eq!(cycles, Vec::<&str>::new(), "{}", tail(said));
}

#[test]
fn a_machine_keeps_the_host_key_its_first_boot_made() {
    // Q-128 on a booted machine, twice: the first boot creates the pool and
    // its datasets (Q-370), makes the host key -- Ed25519 alone -- hands it
    // to the keyring, which keeps it in the vault's runtime half on the
    // pool, and the host key agent is given it as a credential, which sshd
    // signs through and never holds. The second boot makes none, and a
    // client is shown the same key. And Q-130: the first boot
    // makes the machine's ID on the ESP it booted from, and the second reads
    // the same one there.
    //
    // A machine of a project (round 15): its build makes the vault it
    // carries from the project's, under a passphrase of its own -- which its
    // hypervisor is handed, and which the project's vault keeps.
    //
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    let at = workspace();
    let configuration = kept_in_its_project(&at, |fixture| fixture);
    signing_keys(&at.join("keys"));
    built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = vault_secret(&at, "passphrase_kept");
    assert_ne!(own, PASSPHRASE, "the machine's passphrase is its own");
    let file = its_raw_disk(&at);

    let boot = |name: &str| {
        let workspace = at.join(name);
        std::fs::create_dir_all(&workspace).expect("a directory for the machine");
        let (mut machine, port) = with_ssh_forwarded(|network| {
            Machine::start(
                &enrolled_firmware(&at.join("keys"), &at),
                &workspace,
                &machine::Machine {
                    memory: atomos_qemu::machine::mebibytes(2048),
                    disks: vec![booted_from(&started_from(&at))],
                    cards: vec![card("52:54:00:00:04:01", Some(0x10), network)],
                    credentials: vec![credential("atomos.vault", &own)],
                    ..described(&workspace)
                },
            )
        });
        let said = plain(&machine.until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Boot.duration(),
        ));
        it_handed_over(&said);
        for claim in KEPT_CLAIMS {
            assert!(
                reported(&said)
                    .iter()
                    .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
                "{claim} was not answered on the {name} boot:\n{}",
                tail(&said)
            );
        }
        every_claim_it_makes_about_itself(&said, &[], 20);
        let keys = host_keys_at(port, "ed25519", Timeout::Boot.duration());
        // And no key of another kind: the machine has the one.
        let others = host_keys_at(port, "rsa,ecdsa", Timeout::Boot.duration());
        machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(keys.len(), 1, "one Ed25519 host key: {keys:?}");
        assert!(keys[0].starts_with("ssh-ed25519 "), "{keys:?}");
        assert!(others.is_empty(), "keys of other kinds: {others:?}");
        (said, keys[0].clone())
    };

    let (first, key) = boot("first");
    assert!(
        first.contains("Finished sshd-keygen.service"),
        "the first boot made no key:\n{}",
        tail(&first)
    );
    assert!(
        first.contains("ssh_host_ed25519_key was kept for sshd-keygen.service"),
        "the first boot's key was not handed to the keyring:\n{}",
        tail(&first)
    );

    created_on_its_member(&first, "data", &file, "/dev/vda");

    let (again, kept) = boot("again");
    assert_eq!(kept, key, "the second boot answered with another host key");
    assert!(
        !again.contains("creating the pool"),
        "the second boot created the pool again:\n{}",
        tail(&again)
    );
    let (id, made) = machine_id(&first);
    assert!(
        made,
        "the first boot found an ID it had not made:\n{}",
        tail(&first)
    );
    assert_eq!(
        machine_id(&again),
        (id, false),
        "the second boot did not read the ID the first made off the ESP"
    );
    assert!(
        !again.contains("Finished sshd-keygen.service"),
        "the second boot made a key again:\n{}",
        tail(&again)
    );
}

#[test]
fn the_host_key_agent_restarted_or_ended_takes_sshd_with_it_and_signs_again() {
    // Without a pool, the agent killed -- as a crash ends it -- or restarted
    // by hand takes ssh.service with it (`Requires=`, `RestartMode=normal`),
    // a new connection is signed with the same key, and every claim holds.
    let at = workspace();
    let (mut machine, port, _) = a_machine_to_log_in_to(&at);
    let root = at.join("keys/ssh-root");
    let key = host_keys_at(port, "ed25519", Timeout::Boot.duration());
    assert_eq!(key.len(), 1, "one Ed25519 host key: {key:?}");
    for act in [
        "systemctl kill --signal=SIGKILL atomos-ssh-host-key-agent.service",
        "systemctl restart atomos-ssh-host-key-agent.service",
    ] {
        let after = agent_and_sshd_after(port, &root, act);
        assert_eq!(after, "agent anew ssh anew active", "{act}");
        let signed = host_keys_at(port, "ed25519", Timeout::Boot.duration());
        assert_eq!(signed, key, "not signed with the same key after: {act}");
    }
    let again = plain(&machine.ask_again(Timeout::Scenario.duration()));
    every_claim_it_makes_about_itself(&again, &[], 20);
    drop(machine);
}

#[test]
fn an_encrypted_pool_opens_its_early_datasets_before_its_vault_and_the_rest_after() {
    // Q-399 and Q-370 on a booted machine: the kept machine's pool
    // encrypted, its vault opened by its hypervisor. Its first start creates
    // the pool, makes the early key -- once the passphrase opens the vault
    // the image carries -- keeps it sealed under the machine's own
    // passphrase in the pool's property, and makes the journal's and the
    // runtime vault's datasets with it, the rest with the key the vault
    // derives for the pool. The start after opens the early key the pool
    // keeps the way the vault opens, loads it and mounts its two datasets,
    // opens the vault, and gives the rest its key. On both, every claim of
    // the early key's holds, and every other.
    //
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    let at = workspace();
    let configuration =
        kept_in_its_project(&at, |fixture| common::fixtures::kept_encrypted(&fixture));
    signing_keys(&at.join("keys"));
    built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = vault_secret(&at, "passphrase_kept");
    let file = its_raw_disk(&at);

    let boot = |name: &str| {
        let workspace = at.join(name);
        std::fs::create_dir_all(&workspace).expect("a directory for the machine");
        let (mut machine, port) = with_ssh_forwarded(|network| {
            Machine::start(
                &enrolled_firmware(&at.join("keys"), &at),
                &workspace,
                &machine::Machine {
                    memory: atomos_qemu::machine::mebibytes(2048),
                    disks: vec![booted_from(&started_from(&at))],
                    cards: vec![card("52:54:00:00:04:05", Some(0x10), network)],
                    credentials: vec![credential("atomos.vault", &own)],
                    ..described(&workspace)
                },
            )
        });
        let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
        it_handed_over(&said);
        let answers = reported(&said);
        for claim in [
            "storage:early_encrypted/data",
            "storage:early_key_sealed/data",
            "storage:early_order/data",
            "storage:encrypted/data",
            "storage:key_not_on_disk/data",
            "storage:reserved/data",
            "journal:dataset",
            "journal:boot_kept",
        ]
        .iter()
        .chain(KEPT_CLAIMS)
        {
            assert!(
                answers
                    .iter()
                    .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
                "{claim} was not answered on the {name} boot:\n{}",
                tail(&said)
            );
        }
        every_claim_it_makes_about_itself(&said, &[], 20);
        let key = at.join("keys/ssh-root");
        root_logs_in(&machine, port, &key);
        let (read, sealed) = logged_in_as(
            "root",
            port,
            &key,
            "zfs get -H -o value atomos:early-key data",
        );
        assert!(read, "{sealed}");
        machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("{why}"));
        (said, sealed.trim().to_owned())
    };
    let (first, sealed) = boot("first");
    created_on_its_member(&first, "data", &file, "/dev/vda");
    // Sealed under the machine's own passphrase, which opens it.
    let early = atomos_vault::EarlyKey::open(&sealed, &atomos_secret::SecretBox::from(own.clone()))
        .unwrap_or_else(|why| panic!("the early key the pool keeps: {why}"));
    let (again, kept) = boot("again");
    assert!(!again.contains("creating the pool"), "{}", tail(&again));
    assert_eq!(kept, sealed, "the second boot made another early key");
    assert_eq!(early.expose_secret().len(), 32);
}

#[test]
fn a_machine_asks_for_its_vault_s_passphrase_until_it_is_the_one() {
    // Q-115's other way: nobody hands the machine its passphrase, so it asks
    // on its console -- here the serial line -- through systemd's password
    // agents, and asks again when what was typed does not open the vault.
    let at = workspace();
    let configuration = vaulted(&at, |fixture| {
        let fixture = edited(&fixture, "unlock: hypervisor", "unlock: passphrase");
        // PAP, chosen, where the other machine negotiates: the provider
        // takes either, and each profile says what it was told.
        edited(
            &fixture,
            "      password: vault:isp\n",
            "      password: vault:isp\n      authentication: pap\n",
        )
    });
    let own = vaulted_built(&at, &configuration);
    its_raw_disk(&at);

    // A provider that asks for MS-CHAPv1 first, which no machine may agree
    // to: declined, and PAP taken where the machine asks for it.
    let provider = its_provider(&at, Proof::MsChapV1);
    let behind_the_provider = named(BEHIND_THE_PROVIDER);
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &on_its_floor(
            &at,
            machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                disks: vec![booted_from(&started_from(&at))],
                cards: vec![
                    Card {
                        network: provider.card().clone(),
                        ..vaulted_card()
                    },
                    vaulted_office(),
                ],
                credentials: qemu::failing(&behind_the_provider).into_iter().collect(),
                ..described(&at)
            },
        ),
    );
    let question = "the passphrase of this machine's vault";
    // Typed once the console's password agent reads: it lets go of what was
    // typed before it began, as a person would see by waiting for it.
    let asking = "Starting password query on /dev/ttyS0";
    let said = said_times(&machine, asking, 1, Timeout::Boot.duration());
    assert!(said.contains(question), "it did not ask:\n{}", tail(&said));
    std::thread::sleep(Duration::from_secs(1));
    machine.type_line("not the passphrase");
    let said = said_times(&machine, asking, 2, Timeout::Boot.duration());
    assert!(
        said.contains("that passphrase does not open the vault; asked again")
            && said.matches(question).count() >= 2,
        "a wrong passphrase was not asked again:\n{}",
        tail(&said)
    );
    std::thread::sleep(Duration::from_secs(1));
    machine.type_line(&own);
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
    for claim in [
        "vault:held_open/passphrase",
        "vault:opened_by/passphrase",
        "vault:not_opened_halts/passphrase",
    ] {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
    every_claim_it_makes_about_itself(&said, BEHIND_THE_PROVIDER, 20);
    declined_for(&provider.seen(), Proof::MsChapV1, Proof::Pap);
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
    let again = plain(&machine.ask_again(Timeout::Scenario.duration()));
    every_claim_it_makes_about_itself(&again, &[], 20);
    drop(machine);
}

// --- the administrators' rights --------------------------------------------

#[test]
fn an_administrator_diagnoses_a_machine_only_where_the_right_reaches_it() {
    // Decision 0096 on a running machine: tester holds `full`, dora
    // `diagnostics` on `bounded`, erin `diagnostics` on `elsewhere` alone.
    // Logged in as the diagnostics principal, dora is told the machine's
    // state, and refused the command she asks for and a terminal; erin,
    // whose right reaches another machine, is let in neither as the
    // principal nor as anybody; ada, a user of the machine with no right,
    // is not let in as the principal. The principal's claims answered at
    // boot here are each broken and mended in the gateway's breaking run.
    let at = workspace();
    let mut diagnosing = None;
    // The memory its image recommends: a machine of a project with an
    // administrator is held to the minimum (decision 0099).
    let (machine, port, ada) =
        a_machine_of_its_project_to_log_in_to(&at, machine::mebibytes(2048), |project| {
            diagnosing = Some(admitted_to_diagnose(project));
        });
    let diagnosing = diagnosing.expect("the administrators admitted");
    let said = plain(&machine.said());
    for claim in PRINCIPAL_CLAIMS {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }

    // dora: the state, said by the principal's program and nothing else.
    let (ended, state) = logged_in_as(DIAGNOSTICS, port, &diagnosing.here, "");
    assert!(ended, "dora was not told the state: {state}");
    assert!(
        state
            .lines()
            .any(|line| line.split_whitespace().eq(["machine", "bounded"])),
        "{state}"
    );
    // A command she asks for is refused by the program, whatever it is.
    let (ended, refused) = logged_in_as(DIAGNOSTICS, port, &diagnosing.here, "id -u");
    assert!(
        !ended && refused.contains("refused: a command"),
        "{refused}"
    );
    assert!(!refused.lines().any(|line| line.trim() == "0"), "{refused}");
    // And no terminal: asked for one, sshd says so and gives none.
    let tty = atomos_testkit::run::command("ssh")
        .args(["-tt", "-i"])
        .arg(&diagnosing.here)
        .args([
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-p",
            &port.to_string(),
            &format!("{DIAGNOSTICS}@127.0.0.1"),
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("ssh runs; the effect stage checks that it is installed");
    let told = String::from_utf8_lossy(&tty.stderr);
    assert!(told.contains("PTY allocation request failed"), "{told}");

    // erin, whose right is held on another machine: no key of hers is here.
    for user in [DIAGNOSTICS, "ada", "root"] {
        assert!(
            refused_by_key(user, port, &diagnosing.elsewhere),
            "erin was not refused as {user}"
        );
    }
    // ada, a user of the machine and no administrator, is herself alone.
    assert!(
        refused_by_key(DIAGNOSTICS, port, &ada),
        "ada was not refused as the principal"
    );
    // And dora is let in still: the refusals were sshd's, of those keys. Each
    // cost the address they came from five seconds of `PerSourcePenalties`
    // (the ssh module's): four of them, and sshd drops every connection
    // from 10.0.2.2 -- QEMU's user network gives it to all of them -- until
    // the penalty ends ("activating ipv4 penalty of 19 seconds", the effect
    // stage, 688b27f96), so dora is asked again until it has.
    let deadline = std::time::Instant::now() + Timeout::Start.duration();
    let state = loop {
        let (ended, state) = logged_in_as(DIAGNOSTICS, port, &diagnosing.here, "");
        if ended {
            break state;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "dora was not let in after them, past the penalty: {state}\n{}",
            tail(&plain(&machine.said()))
        );
        std::thread::sleep(Duration::from_secs(2));
    };
    assert!(
        state
            .lines()
            .any(|line| line.split_whitespace().eq(["machine", "bounded"])),
        "{state}"
    );
    drop(machine);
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
    let prober = alone_in_a_project(&prober_at, PROBER_CONFIGURATION);
    built(&prober_at, &prober.display().to_string(), true, None);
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
    let prober = Machine::start(
        &enrolled_firmware(&prober_at.join("keys"), &prober_at),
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
                // keys directory: what the clock's NTS is served by (Q-263).
                (
                    "authority",
                    gateway_at.join("atomos.project.keys").join("ca-root.crt"),
                ),
            ]
            .into_iter()
            .map(|(name, file)| Handed {
                name: name.to_owned(),
                file,
            })
            .collect(),
            ..described(&prober_at)
        },
    );
    let standing = prober.until(&["TESTD probing"], Timeout::Boot.duration());
    assert!(
        standing.contains("TESTD probing"),
        "the prober did not stand on its wires:\n{}",
        tail(&standing)
    );

    let gateway_cards: Vec<Card> = GATEWAY_WIRES
        .iter()
        .enumerate()
        .map(|(index, (_, mac, slot, _))| card(mac, Some(*slot), wire(&prober_at, index, false)))
        .collect();
    let own = vault_secret(&gateway_at, "passphrase_gateway");
    let gateway = Machine::start(
        &enrolled_firmware(&gateway_at.join("keys"), &gateway_at),
        &gateway_at,
        &on_its_floor(
            &gateway_at,
            machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                disks: vec![booted_from(&started_from(&gateway_at))],
                cards: gateway_cards,
                credentials: vec![credential("atomos.vault", &own)],
                // On the prober's wires: started in the test's workspace, which
                // holds both machines' directories.
                directory: enclosing(&[&prober_at, &gateway_at]),
                ..described(&gateway_at)
            },
        ),
    );
    let gateway_said = gateway.until(&["TESTD summary"], Timeout::Boot.duration());
    let prober_said = prober.until(&["TESTD probed summary"], Timeout::Scenario.duration());

    every_claim_it_makes_about_itself(&gateway_said, &[], 40);
    every_claim_it_makes_about_itself(&prober_said, &[], 10);
    the_prober_asked_every_one(&claims, &prober_said);
}

// --- Secure Boot -------------------------------------------------------------

#[test]
fn a_signed_image_boots_under_secure_boot_and_one_changed_byte_does_not() {
    // Q-137 end to end: the build signs the UKI with the db key it finds
    // beside the configuration's other keys -- here one of the test's own --
    // and firmware that enforces Secure Boot, its variables enrolling the
    // key's certificate (M0.47), starts it. The same UKI with one byte of its
    // root filesystem changed is refused before a byte of it runs: which is
    // why there is no dm-verity.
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
    let said = plain(&machine.until(
        &["Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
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
    // the same key. A build never signs a test image -- one with a rescue
    // shell on its command line and a daemon that runs what it is asked
    // would start on every machine that trusts the key -- and the test's
    // key is trusted by nothing but this firmware.
    let fitted = atomos_engine::deliver::tested(
        &std::fs::read(output(&at, "efi")).expect("the UKI"),
        &atomos_engine::deliver::Daemon::alone(
            &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
        ),
        atomos_engine::deliver::TestParts::default(),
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
            ..described(&tested_at)
        },
    );
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    assert!(
        said.contains("Secure boot enabled"),
        "the kernel did not find Secure Boot on:\n{}",
        tail(&said)
    );
    every_claim_it_makes_about_itself(&said, &[], 10);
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
    let said = plain(&machine.until_any(
        &["Linux version", "Access Denied"],
        Timeout::Boot.duration(),
    ));
    assert!(
        said.contains("Access Denied") && !said.contains("Linux version"),
        "a changed UKI was not refused:\n{}",
        tail(&said)
    );
}

#[test]
fn a_machine_with_a_pool_loads_the_openzfs_its_build_signed() {
    // Decision 0054, M19.2: the module built for the image's kernel and
    // signed with the db key loads under Secure Boot -- lockdown and
    // `module.sig_enforce=1` -- with only the firmware's keys in db; its
    // signer is the db certificate's, nothing is tainted as unsigned, and
    // the programs are of the same build as the module.
    //
    // A machine of a project whose vault its hypervisor opens: its build
    // makes the machine's own passphrase, which the hypervisor is handed.
    loads_the_openzfs_its_build_signed(&workspace());
}

#[test]
fn a_machine_rebooted_while_it_creates_its_pool_keeps_it_as_its_own_at_the_next_start() {
    // Q-370 against a reboot asked at the first start while the pool is
    // created: nothing fails to start in the shutdown nor after, and the
    // start after imports the pool by the GUID its ESP keeps.
    kept_as_its_own_after_a_reboot_asked_while_it_is_created(&workspace());
}

#[test]
fn a_mirror_started_without_a_member_is_imported_degraded_and_heals_once_it_is_back() {
    // Decision 0054 and Q-296 on a running machine (archreview-r7 R7-4): a
    // mirror of two disks started with one absent is imported without it,
    // never forced, and said at the error level; the health check fails
    // with OpenZFS's own reason, and exactly the claims of its health and
    // its disks fail. The member back, ZFS resilvers it and every claim
    // holds. Then Q-265: every place it writes to filled, the pool's room
    // watch failing with its warning while it is full, and every claim
    // holding again once it is emptied. And what OpenZFS printed held to
    // the texts the host tests of the scripts run against.
    a_mirror_absent_a_member_and_back(&workspace());
}

#[test]
fn a_machine_with_a_pool_keeps_its_journal_there_across_a_restart_of_journald() {
    // Q-136, Q-557: the journal kept on the pool, in its own dataset; who
    // reads it claimed at the first start; a line written before journald
    // restarts read from the pool after it. No seal is asked of it: journald
    // seals nothing until atomos seals the journal itself (Q-439 as amended
    // 2026-12-22, roadmap M4.123).
    keeps_its_journal_on_the_pool_across_a_restart(&workspace());
}

// --- atomos test ------------------------------------------------------------

/// The gateway's claims whose breaking is named, beside the diagnostics
/// principal's: the two whose breakers no boot without a world can bite
/// (stage 3 at 0ee0371e) -- the world's forged answer refused, which must
/// first come through with checking disabled, and Kea serving nothing on
/// the network the gateway only joins, while it serves the others -- and
/// the two layers of a helper's confinement only the kernel lays, each
/// broken by a drop-in that takes the call from the claim's process
/// (decision 0139) -- and the reflector's, which the prober asks while
/// they are broken.
const BITTEN: &[&str] = &[
    "dns:refuses_forgeries",
    "networks:serves_nothing/uplink",
    "hardening:confinement/landlock",
    "hardening:confinement/seccomp",
    // The reflector's (roadmap M5.68), each broken by its table laid over
    // without what it announces -- or with the pair the other way -- while
    // the prober asks it.
    "reflect:mdns/dmz/private",
    "reflect:one_way/dmz/private",
    "reflect:ssdp/dmz/private",
    "reflect:rate/dmz",
];

#[test]
fn atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one() {
    // Q-144 from the command line: the gateway's image as it ships, handed to
    // `atomos test` as a file, is booted -- as the image made from it for a
    // test, its own disk beside it (Q-184) -- beside the prober the command
    // builds for itself, a card on each wire, in the slots the image's
    // bindings name, and every claim it carries is answered, by the daemon
    // laid over it or from its networks.
    let at = workspace();
    let (gateway, own) = gateway_as_it_ships(&at);
    let image = its_raw_disk(&at);
    // A raw disk is gibibytes, holes and all: what it was is its length and
    // the moment it was last written.
    let written = |image: &Path| {
        let metadata = std::fs::metadata(image).expect("the image");
        (metadata.len(), metadata.modified().expect("a moment"))
    };
    let before = written(&image);
    // Tested as an image is (Q-170): the vault it was built with named, a
    // copy of which it is handed, opened by the machine's own passphrase,
    // and the keys directory the instance's root is in, which the sites of
    // the internal CA's are asked by -- the db certificate the image was
    // signed under beside it ([`gateway_as_it_ships`]).
    let (vault, keys) = (
        at.join("keys").join("vault").display().to_string(),
        at.join("atomos.project.keys").display().to_string(),
    );
    let its_vault = ["--yes", "--vault", &vault, "--keys", &keys];
    // Not disturbed: a machine that dials its provider is, with its domain
    // kept and devices joining, in the vaulted machine's test, and this one
    // is about every claim answered and broken.
    let (said, passed) = atomos_test_told(
        &image,
        &at,
        &[&its_vault[..], &["--leave-out", "disturbing"]].concat(),
        &[&own],
    );
    assert!(passed, "the gateway's claims did not all hold:\n{said}");
    assert!(said.contains("Test passed"), "{said}");
    the_prober_held_its_own_claims(&said);
    // And booted again to break each, with the prober as its world (Q-239):
    // every claim that held fails while broken and holds once mended --
    // among them those [`BITTEN`] names, and the diagnostics principal's,
    // its administrator's `full` holding the right (decision 0096).
    broken_and_mended(&said, &[BITTEN, PRINCIPAL_CLAIMS].concat());
    assert!(
        said.contains("from inside, by its daemon, and from its 4 networks"),
        "{said}"
    );
    assert!(
        said.contains("Not asked  0"),
        "every claim was asked by one of the two:\n{said}"
    );
    // And the operator's own tests from outside, asked on the prober's line
    // once the gateway had answered (Q-186).
    for test in [
        "ssh-from-private",
        "no-telnet-from-private",
        "no-ssh-at-private-from-dmz",
        "private-goes-out",
        "private-reaches-dmz-on-https",
        "dmz-stays-out-of-private",
        "private-pings-out",
        "voice-pings-nothing-out",
        "the-world-is-found",
        "a-shop-at-its-address",
        "no-rebinding",
        "the-time-is-told",
        "the-dmz-is-not-told-the-time",
        "private-clients-get-addresses",
        "the-dmz-hands-out-none",
        "the-internet-reaches-nothing",
        "no-remote-desktop",
        "ssh-holds-up",
    ] {
        assert!(
            said.contains(&format!("\u{2713} tests:{test} [")),
            "tests:{test} did not hold:\n{said}"
        );
    }
    assert!(
        said.contains("Ask the prober the operator's tests it asks, once each"),
        "{said}"
    );
    assert_eq!(
        written(&image),
        before,
        "the image under test is never written to"
    );

    // The same image with one claim made untrue on the way: SSH said to
    // answer on a port it does not. Only the claims the UKI carries change --
    // the machine is the same machine -- so the prober asks the untrue one,
    // and the command fails naming it.
    // The claims as the build wrote them: of the machine of the project it
    // was built from, each said of its file's line.
    let config = assembled(&gateway);
    let claims =
        atomos_config::expectations::wire::write(&atomos_config::expectations::derive(&config));
    // The SSH module's own claim, not the operator's test of the same port,
    // which a merge leaves out below.
    let line = claims
        .lines()
        .find(|line| line.starts_with("ssh:") && line.contains("\tport-open\tprivate\ttcp/22\t"))
        .expect("a claim that SSH answers on the private network");
    let id = line.split('\t').next().expect("an id");
    let untrue = line.replace("\ttcp/22\t", "\ttcp/23\t");
    let tampered_at = at.join("tampered.img");
    tampered_copy(&image, &tampered_at, (line.as_bytes(), untrue.as_bytes()));
    // The operator's tests and the scans of every port, which the same
    // machine answered above, are not asked of it again in a merge: what
    // is asked is that the untrue claim fails, and only it.
    let mut leaving = its_vault.to_vec();
    leaving.extend(["--leave-out", "breaking", "--leave-out", "disk"]);
    if !release_tier() {
        leaving.extend(["--leave-out", "tests:", "--leave-out", FIREWALL_ANSWERS]);
    }
    assert!(
        !leaving.iter().any(|selector| id.starts_with(selector)),
        "the untrue claim, {id}, is one the run asks"
    );
    let (said, passed) = atomos_test_told(&tampered_at, &at, &leaving, &[&own]);
    assert!(!passed, "a claim that does not hold passed:\n{said}");
    assert!(said.contains("Test FAILED"), "{said}");
    assert!(
        said.lines()
            .any(|line| line.contains(id) && line.contains("tcp/23")),
        "the untrue claim, {id}, is named with what was found:\n{said}"
    );
    assert!(
        said.contains("1 of "),
        "one claim failed, and only one:\n{said}"
    );
}

#[test]
fn a_router_refuses_what_its_threat_feed_lists_and_keeps_the_version_before() {
    // Decisions 0089 and 0092: every claim holds and is broken, the
    // feeds', the countries' and the operator's tests.
    refused_and_let_through(&workspace());
}

#[test]
fn a_router_on_a_pool_keeps_its_leases_and_its_threat_zones_through_a_reboot() {
    // Decision 0094, the review of 2026-12-16 (finding 5): each kept place
    // claimed to outlive the reboot, what it held there after it, and each
    // claim broken and mended.
    kept_through_a_reboot(&workspace());
}

#[test]
fn a_build_with_test_places_what_ships_and_then_tests_it() {
    // Q-185: `atomos build --test` is a build, then `atomos test` of the
    // first file it placed. What it places is the image that ships -- no
    // daemon in it, no test's command line -- every file the one its record
    // names; the image the test boots is made from it and kept in the cache.
    // And `atomos test` of the configuration builds the same image and tests
    // it, placing nothing beside the configuration.
    let at = workspace();
    let configuration = changed_in_its_project(&at, TESTED_CONFIGURATION, |fixture| fixture);
    // Every machine is tested under Secure Boot (M0.47): the build's keys
    // hold a db key.
    signing_keys(&at.join("keys"));
    let report = at.join("report.xml");
    // A build and a test of what it built: `atomos test`'s time.
    let out = atomos_build(&at, &configuration.display().to_string(), None)
        .args(["--test"])
        // Its claims broken by the tests that boot it as it ships; a degraded
        // link's rounds are the project test's to prove
        // (`atomos_test_boots_a_project_s_machines_beside_each_other`).
        .args(["--leave-out", "breaking"])
        .args(["--leave-out", "delay", "--leave-out", "loss"])
        .args(["--testd".into(), shipped("atomos-testd")])
        .args(["--report".into(), format!("junit={}", report.display())])
        .timeout(Timeout::Acceptance)
        .output()
        .expect("atomos runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "the build or its test failed:\n{said}"
    );
    assert!(
        said.contains("Build complete") && said.contains("Test passed"),
        "{said}"
    );
    assert!(said.contains("from inside, by its daemon"), "{said}");
    assert!(
        said.contains("Not asked  0"),
        "every file the build placed is there, the UKI tested on a disk around it:\n{said}"
    );
    assert!(!said.contains("warning[not-tested]"), "{said}");
    // Each claim as its answer arrived, counted against how many the run
    // said there are (round 15's 3.2) -- the last told the last of them --
    // and the report a CI reads.
    assert!(
        said.contains("     \u{2713} hardening:ptrace [hardening:-] "),
        "{said}"
    );
    its_mounts_held(&said);
    let total = said
        .lines()
        .find_map(|line| {
            line.strip_prefix("note: ")?
                .strip_suffix(" claims, each said as it is answered")
        })
        .expect("how many claims there are, said first");
    assert!(
        said.lines()
            .any(|line| line.ends_with(&format!(" {total} of {total}"))),
        "{said}"
    );
    let report = std::fs::read_to_string(&report).expect("the JUnit report");
    assert!(
        report.contains("<testsuites name=\"atomos test\"") && report.contains(" failures=\"0\" "),
        "{report}"
    );

    let uki = std::fs::read(output(&at, "efi")).expect("the UKI");
    let cmdline =
        atomos_image::uki::carried(&uki, atomos_image::uki::Section::Cmdline).expect("its cmdline");
    assert!(
        !atomos_engine::deliver::fitted_for_a_test(std::str::from_utf8(cmdline).expect("text")),
        "the UKI placed is the one that ships"
    );
    let layer = format!(
        "{}/usr/lib/atomos/atomos-testd",
        atomos_engine::deliver::TEST_LAYER
    );
    assert!(
        !uki.windows(layer.len())
            .any(|window| window == layer.as_bytes()),
        "no test's parts in what ships"
    );
    // Neither written to by the test, nor anything else beside them: what an
    // update into the other slot is made of -- the UKI, the system, its
    // verity and the boot loader (decision 0061) -- and no disk, which is the
    // installer's to write (decision 0141).
    let record = std::fs::read_to_string(at.join("image.manifest.json")).expect("the record");
    every_file_is_the_one_the_record_names(&record, &at, &said);
    assert_eq!(
        names_in(&at)
            .into_iter()
            .filter(|name| name.starts_with("image."))
            .collect::<Vec<_>>(),
        [
            "image.cdx.json",
            "image.efi",
            "image.loader.efi",
            "image.manifest.json",
            "image.root-verity.raw",
            "image.root.raw"
        ]
    );
    let kept = std::fs::read_dir(at.join("cache/tests"))
        .expect("the test images in the cache")
        .filter(|entry| {
            entry.as_ref().is_ok_and(|entry| {
                entry
                    .path()
                    .extension()
                    .is_some_and(|ending| ending == "efi")
            })
        })
        .count();
    assert_eq!(kept, 1, "the image made for the test, in the cache");

    tested_elsewhere_it_places_nothing(&at, &configuration);
}

#[test]
fn a_test_s_files_are_placed_on_the_pool_s_dataset_just_before_it_is_asked() {
    // Roadmap M3.151, decision 0277 section 4 -- requirement: a test's files
    // are read where the configuration names them, laid in the test's own
    // layer, and placed by the daemon just before each ask of the test,
    // below a pool's dataset mounted after the root was laid, with their
    // mode and owner; and taken away after it. Technique: an end-to-end test
    // of `atomos test` on a machine built for it, whose test uses its file
    // up -- an import that moves the readings into its store -- and is asked
    // again after each disturbance. Oracles: the machine's own `sha256sum`,
    // which finds each file whole at the place the test names as the test
    // is asked, and `stat`, which finds the mode and owner written for it
    // and root's group, at every ask; `test`, asked as the next test, which
    // finds nothing left there, not even the directory made for the files;
    // and what the run said it placed, from where, with which mode and
    // owner.
    let at = workspace();
    let project = at.join("placed");
    std::fs::create_dir_all(project.join("tests")).expect("a directory for the project");
    for file in [
        "atomos.project.yaml",
        "placed.atomos.yaml",
        "tests/readings.csv",
        "tests/readings.sha256",
    ] {
        std::fs::copy(Path::new(PLACED).join(file), project.join(file)).expect("the fixture");
    }
    let (said, passed) = atomos_test(&project.join("placed.atomos.yaml"), &at);
    assert!(passed, "the claims did not all hold:\n{said}");
    // And again after each disturbance -- every claim held again -- each
    // ask of the import finding the readings the one before used up placed
    // anew: a reset just after the files were taken away finds them gone,
    // their removal written to the pool before it was said.
    assert!(said.contains("Disturbing passed"), "{said}");
    for test in ["readings-are-imported", "the-import-is-taken-away"] {
        assert!(
            said.contains(&format!("\u{2713} tests:{test} [")),
            "tests:{test} did not hold:\n{said}"
        );
    }
    for placed in [
        "tests:readings-are-imported places /srv/import/readings.csv (0640, owned by readings), \
         from tests/readings.csv",
        "tests:readings-are-imported places /srv/import/readings.sha256 (0644, owned by root), \
         from tests/readings.sha256",
    ] {
        assert!(said.contains(placed), "{placed}:\n{said}");
    }
}

#[test]
fn atomos_test_opens_a_copy_of_the_vault_and_never_the_operator_s() {
    // Q-170 from the command line: a machine whose vault opens at boot,
    // tested as `atomos test` tests a configuration -- the vault's passphrase
    // asked for once, given on standard input here, and the machine handed a
    // copy of the vault under a passphrase of the run's own: as its
    // hypervisor's credential, or typed at its console when it asks. The
    // operator's vault is the same file afterwards, and its passphrase is in
    // nothing that was said.
    //
    // A machine of a project (round 15): the project's vault's passphrase is
    // asked once, by the build, which makes the machine's own vault from it;
    // the test opens a copy of that one by the passphrase the build had.
    let at = workspace();
    for unlock in ["hypervisor", "passphrase"] {
        let project = at.join(unlock);
        let configuration = kept_in_its_project(&project, |fixture| {
            common::fixtures::kept_unlocked_by(&fixture, unlock)
        });
        let vault = project.join("atomos.project.vault");
        let before = std::fs::read(&vault).expect("the vault");
        // Booted twice, the second time to break what it claims: handed the
        // copy again, its pools and the keyring's claims broken and mended.
        // Its power lost once, with the pool mounted and its journal on it
        // -- the fault the pool and the journal are to come back from --
        // where its hypervisor hands it the copy
        // again; the rest of the world is the vaulted machine's to disturb.
        let disturbed: &[&str] = if unlock == "hypervisor" {
            LOSES_ITS_POWER
        } else {
            &["--leave-out", "disturbing"]
        };
        let (said, passed) = atomos_test_told(
            &configuration,
            &at,
            &[&["--yes", "--unbroken", FIREWALL_ANSWERS], disturbed].concat(),
            &[PASSPHRASE],
        );
        assert!(passed, "{unlock}: the claims did not all hold:\n{said}");
        assert!(said.contains("Breaking passed"), "{unlock}: {said}");
        zfs_loaded_under_secure_boot(&said);
        if unlock == "hypervisor" {
            assert!(said.contains("Disturbing passed"), "{said}");
            assert!(said.contains("its reset button pressed"), "{said}");
            // Its pool filled and emptied (Q-265), the journal whole after
            // it (Q-287): the journal's room is its own, and journald writes
            // this boot to the kept journal still -- asked again after the
            // disturbance, and holding, or the run would not have passed.
            assert!(
                said.contains("Fill its writable layer and each pool"),
                "{said}"
            );
            // Each filled -- the pool through the dataset its configuration
            // declares.
            assert!(
                said.contains("filled: upper, pool data at /srv/home;"),
                "{said}"
            );
            assert!(said.contains("journal:boot_kept"), "{said}");
            assert!(said.contains("storage:reserved/data"), "{said}");
        }
        for claim in ["vault:held_open", "vault:opened_by"] {
            assert!(
                said.contains(&format!("\u{2713} {claim}/{unlock} [")),
                "{unlock}: {claim} was not answered:\n{said}"
            );
        }
        // And root, from the network SSH answers on, with the key the build
        // made it and kept beside the configuration (Q-159).
        assert!(
            said.contains("\u{2713} ssh:logs_in/root ["),
            "{unlock}: root did not log in:\n{said}"
        );
        // And the name service switch's accounts systemd makes up (Q-232).
        for claim in ["nss:installed", "nss:asked"] {
            assert!(
                said.contains(&format!("\u{2713} {claim} [")),
                "{unlock}: {claim} did not hold:\n{said}"
            );
        }
        // And the operator's own tests, each asked once (Q-186).
        for test in KEPT_TESTS {
            assert!(
                said.contains(&format!("\u{2713} tests:{test} [")),
                "{unlock}: tests:{test} did not hold:\n{said}"
            );
        }
        // The operator's vault gained, the first time it was built, the
        // machine's passphrase, the key its receiver of pushed versions
        // answers with -- a project with an administrator pushes versions
        // (decision 0098) -- and the project's SSH host authority, as SSH
        // answers on the machine (decision 0268) -- and nothing else; the
        // machine's own vault is beside its keys.
        assert_ne!(std::fs::read(&vault).expect("the vault"), before);
        let listed = atomos_typed(
            &["vault".as_ref(), "list".as_ref(), project.as_os_str()],
            &[],
        );
        let receiver = atomos_config::schema::vault::receiver_entry("kept");
        assert!(
            listed.contains("passphrase_kept")
                && listed.contains(&receiver)
                && listed.contains(atomos_vault::ssh::ENTRY)
                && listed.contains("Entries  3"),
            "{unlock}: {listed}"
        );
        assert!(
            !said.contains(PASSPHRASE),
            "{unlock}: the passphrase was said"
        );
    }
}

#[test]
fn a_machine_dials_again_when_its_provider_hangs_up_or_its_line_dies() {
    // Q-157's ugly cases on a booted machine: a provider that asks for
    // EAP-MD5 first -- which the machine declines, negotiating, as it
    // declines it always (the cryptography standard of 2026-12-13) -- then
    // CHAP, hangs up, and whose line goes dead and comes back. Each time the
    // machine dials again, and each session after the first has the next
    // address, as a provider's do.
    let at = workspace();
    let configuration = changed_in_its_project(&at, DIALLING_CONFIGURATION, |fixture| fixture);
    let named = configuration.as_os_str();
    admitted(named);
    atomos_typed(
        &["vault".as_ref(), "set".as_ref(), named, "isp".as_ref()],
        &[PASSPHRASE, "the ISP's password"],
    );
    // A machine of a project whose vault its hypervisor opens: built with
    // the project's passphrase, its own vault opened by its own.
    built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = vault_secret(&at, "passphrase_dialing");
    its_raw_disk(&at);

    let provider = its_provider(&at, Proof::EapMd5);
    let _machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&started_from(&at))],
            cards: vec![Card {
                network: provider.card().clone(),
                ..vaulted_card()
            }],
            credentials: vec![credential("atomos.vault", &own)],
            ..described(&at)
        },
    );
    let session = |address: &str| format!("IPCP up, the machine at {address}");
    provider_saw(
        &provider,
        &session("203.0.113.2"),
        Timeout::Scenario.duration(),
    );
    assert!(
        provider.seen().contains(&"CHAP accepted".to_owned()),
        "it proved who it is by CHAP: {:?}",
        provider.seen()
    );
    declined_for(&provider.seen(), Proof::EapMd5, Proof::Chap);

    // Hung up: dialled again at once, and handed the next address -- the
    // provider now asking MS-CHAPv1 first, which the negotiating machine
    // declines as it declined EAP-MD5, for CHAP.
    provider.hang_up_asking(Proof::MsChapV1);
    provider_saw(
        &provider,
        &session("203.0.113.3"),
        Timeout::Scenario.duration(),
    );
    declined_for(&hung_up(&provider.seen()), Proof::MsChapV1, Proof::Chap);

    // A dead line: noticed by the machine within its keepalive's half a
    // minute -- without one it never was -- which goes looking for a
    // provider again, and once the line is back, dials it.
    provider.go_silent();
    provider_saw(&provider, "unanswered: PADI", Timeout::Scenario.duration());
    provider.speak_again();
    provider_saw(
        &provider,
        &session("203.0.113.4"),
        Timeout::Scenario.duration(),
    );
}

#[test]
fn atomos_test_stands_a_provider_in_front_of_a_network_the_image_dials() {
    // Q-157 from the command line: the provider in front of the uplink is
    // the test's, letting in the account the image's world names with the
    // password its vault holds -- read from the test's copy of it -- and the
    // prober is the world beyond it. Every claim the machine makes holds,
    // from inside and from beyond its provider.
    let at = workspace();
    let configuration = changed_in_its_project(&at, DIALLING_CONFIGURATION, |fixture| fixture);
    admitted(configuration.as_os_str());
    atomos_typed(
        &[
            "vault".as_ref(),
            "set".as_ref(),
            configuration.as_os_str(),
            "isp".as_ref(),
        ],
        &[PASSPHRASE, "the ISP's password"],
    );
    // Not disturbed: the provider hanging up on a dead line is the vaulted
    // machine's disturbance, and this test is about the provider standing.
    let (said, passed) = atomos_test_told(
        &configuration,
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
    assert!(
        said.contains("from inside, by its daemon, and from its 1 networks"),
        "{said}"
    );
    // The machine and the prober each started from its own disk: the
    // prober's claims about itself, `updates:blessed` among them, held.
    the_prober_held_its_own_claims(&said);
    // And booted again to break each, the provider in front of it again:
    // the session taken down fails its claims, and is dialled again.
    assert!(said.contains("Breaking passed"), "{said}");
    assert!(said.contains("Not asked  0"), "{said}");
    // The session up with what the vault holds; asked from beyond the
    // provider once it is; and the machine told to ask names of the name
    // server the provider handed out.
    for claim in [
        "networks:pppoe_session/uplink",
        "ssh:closed/uplink",
        "dns:the_machine_is_told_where_to_ask",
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

// --- the flagship, bound ----------------------------------------------------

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
    // the gateway fixture's test breaks (measurement 0073) -- every one of
    // them, and nothing else, so that the list cannot grow unseen.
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

// --- the pairwise variants ---------------------------------------------------

#[test]
fn a_pairwise_variant_holds_every_claim_it_makes() {
    // Round 14's A1: the schema's blocks a factor each, in rows that hold
    // every pair of levels of every two -- each a configuration a build
    // takes, which the modules' tests build in process. Booted here as
    // `atomos test` boots a configuration, its claims asked from inside and
    // from every network: one a merge, a different one each day, and every
    // one in the release tier, disturbed besides. What `atomos test` cannot
    // boot yet says why.
    let at = workspace();
    let named: Vec<_> = atomos_testkit::variants::rows()
        .into_iter()
        .map(|variant| {
            let name = variant.name.clone();
            (variant, name)
        })
        .collect();
    let chosen = to_boot(named);
    assert!(!chosen.is_empty(), "no variant to boot");
    let queue = std::sync::Mutex::new(chosen.into_iter());
    let failed = std::sync::Mutex::new(Vec::new());
    let at_once = if release_tier() { VARIANTS_AT_ONCE } else { 1 };
    std::thread::scope(|scope| {
        for _ in 0..at_once {
            scope.spawn(|| {
                loop {
                    let next = queue.lock().expect("nothing else holds it").next();
                    let Some((variant, name)) = next else {
                        break;
                    };
                    if let Err(why) = booted(&at, &variant, &name) {
                        failed.lock().expect("nothing else holds it").push(why);
                    }
                }
            });
        }
    });
    let failed = failed.into_inner().expect("nothing else holds it");
    assert!(failed.is_empty(), "{}", failed.join("\n\n"));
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
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(said.matches("Test passed").count(), 2, "{said}");
    assert_eq!(said.matches("Disturbing passed").count(), 2, "{said}");
    reported_alike(
        &reports,
        &["router", desk],
        ("tests:no-telnet-on-lan", "atomos.project.yaml"),
    );
    // Where the release tier breaks, a daemon restarted for claim after
    // claim -- Kea for each network, chrony for each of its claims -- is
    // never refused by systemd's start limit, which `systemctl` says as a
    // start "attempted too often" (stage 3 at 758cedc9): testd has systemd
    // forget every unit's starts before each break and each mend.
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
        std::fs::copy(Path::new(BEHIND).join(file), project.join(file)).expect("the fixture");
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
    // on the network -- a source chrony can use (Q-243) -- trusting the root
    // its build was given; the router answers the desk's name with its
    // lease; the project's tests the desk asks of the router; and the page
    // out in the world it asks through the router, which the world serves.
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
        std::fs::copy(Path::new(BEHIND).join(file), project.join(file)).expect("the fixture");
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
    // again: each
    // intermediate renewed and handed to chrony, which serves it, and
    // nothing else moved.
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
        std::fs::copy(Path::new(BEHIND).join(file), project.join(file)).expect("the fixture");
    }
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
}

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
        std::fs::copy(Path::new(LINKED).join(file), project.join(file)).expect("the fixture");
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
