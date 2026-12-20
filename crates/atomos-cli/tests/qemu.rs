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

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use atomos_pppoe::Proof;
use atomos_qemu::machine::{self, Bus, Card, Display, Handed};
use atomos_testkit::qemu::{
    self, Machine, NETWORK_CARD, asked, bench, booted_from, card, credential, described, enclosing,
    plain, user_network, workspace,
};
use atomos_testkit::served::Served;
use atomos_testkit::timeout::Timeout;

use acceptance::atomos_test::{
    DIALLING_CONFIGURATION, FIREWALL_ANSWERS, KEPT_TESTS, LOSES_ITS_POWER, TESTED_CONFIGURATION,
    atomos_test_run, atomos_test_told, broke_as_it_should, broken_and_mended, declined_for,
    held_when_first_told, hung_up, its_mounts_held, names_in, provider_saw, release_tier,
    shared_with_every_test, tested_elsewhere_it_places_nothing, the_prober_held_its_own_claims,
    zfs_loaded_under_secure_boot,
};
use acceptance::booted::{
    NOT_BUILT_YET, beside_its_own, every_claim_it_makes_about_itself, it_handed_over,
    nothing_failed_to_start, pool_disks, pool_listed, reported, tail, the_system_came_up,
};
use acceptance::building::{
    SIGNED_CONFIGURATION, Starting, around, atomos_build, build_for, build_from, build_the_image,
    built, built_answering, built_with_its_manual, created_on_its_member, enrolled_firmware,
    every_machine_keyed, every_program, flagship_in, listed_on, machine_keys, output, shipped,
    signed_as_built, signing_keys, started_from, the_flagship_is_as_checked_out, the_keys_of, wire,
};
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
use acceptance::pooled::{
    loads_the_openzfs_its_build_signed, seals_its_journal_against_a_changed_file,
};
use acceptance::prober::{
    GATEWAY_WIRES, PROBER_CONFIGURATION, gateway_as_it_ships, gateway_with_wireguard,
    handed_to_the_prober, the_prober_asked_every_one,
};
use acceptance::projects::{
    BACKED_UP, BEHIND, INSTALLED, LINKED, LINKED_UPLINKS, NEIGHBOURS, SAMPLED, UPLINKS,
    UPLINKS_CLAIMS, with_its_vault, with_its_vault_one_named_again,
};
use acceptance::record::every_file_is_the_one_the_record_names;
use acceptance::reproducible::{
    archive_state, every_account_was_made_on_the_archive_s_day, record_of,
    the_same_build_again_is_its_cache_s, what_was_built, what_was_listed,
};
use acceptance::rights::{DIAGNOSTICS, PRINCIPAL_CLAIMS, admitted_to_diagnose, refused_by_key};
use acceptance::router::{
    CLIENT_CARDS, CLIENT_SLOTS, IN_THE_REAL_WORLD, PRIVATE_CARDS, ROUTER_NOT_BUILT_YET,
    UPLINK_CARD, cables_pulled_and_reset, router_and_client_built,
};
use acceptance::slots::{
    Started, Update, after_the_last, fell_back_after_three_tries, held_with_the_updater,
    installed_beside_another_system, read_at, until_said, updated, updated_on,
    with_its_system_spoiled, writes_said,
};
use acceptance::threats::{kept_through_a_reboot, refused_and_let_through};
use acceptance::variants::{VARIANTS_AT_ONCE, booted, to_boot};
use acceptance::vaulted::{
    BEHIND_THE_PROVIDER, OPERATORS_TESTS_OF_THE_CLOCK, PASSPHRASE, RADIO_CONFIGURATION,
    VAULTED_CLAIMS, admitted, atomos_installed, atomos_typed, its_provider, named,
    the_sensor_is_handed_its_file, the_vaulted_machine_as_atomos_test_tests_it, vaulted,
    vaulted_built, vaulted_card, vaulted_office,
};
use acceptance::vm::{
    ANSWERED_ON_ITS_DISK, CACHE_UUID, VM_CONFIGURATION, alone_in_a_project, assembled,
    broken_again, changed_in_its_project, empty_disk, filesystem, in_its_project, root_logs_in,
    smartd_watches_both, the_watchdog_is_kept,
};
use common::fixtures::edited;

#[test]
fn a_configuration_becomes_a_machine_that_starts() {
    let at = workspace("built-image");
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    signing_keys(&at.join("keys"));
    let image = build_the_image(&at);
    assert_eq!(&image[..2], b"MZ", "what came out is a PE image");

    // On a disk around it, as an installation's: and Q-370, the gateway's
    // pool `system` is two disks, which the installer marks as its members --
    // stood in for here -- and the machine creates the pool on them at its
    // first start.
    let members = pool_disks(&at, "system", 2);
    let disk = at.join("gateway.qcow2");
    around(
        &disk,
        &image,
        pool_listed("system", 2).as_bytes(),
        Starting::Built(&output(&at, "efi")),
    );
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            disks: beside_its_own(&disk, &members),
            ..described(&at)
        },
    );
    // Long enough for firmware to read a hundred and eighty megabytes off an
    // emulated disk and for systemd to finish; short enough that a hang is a
    // failed test rather than a stopped pipeline.
    //
    // Without the terminal's own half of it: a boot is coloured, and a test
    // asserting on a sentence with escape sequences in the middle of it is a
    // test about a terminal.
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));

    it_handed_over(&said);
    the_system_came_up(&said);
    assert!(
        said.contains("creating the pool system on mirror "),
        "the pool was not created on its two disks:\n{}",
        tail(&said)
    );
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
    ] {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
    every_claim_it_makes_about_itself(&said, NOT_BUILT_YET, 40);
    nothing_failed_to_start(&said);
}

// --- the vm target -------------------------------------------------------

#[test]
fn a_virtual_machine_boots_from_the_disk_it_was_built_as() {
    // The vm target end to end (Q-070, Q-071): the configuration becomes one
    // qcow2 file, and a hypervisor with nothing but that file on a virtio disk
    // starts it -- firmware, partition table, ESP, UKI, kernel, systemd -- and
    // the machine answers its own claims, including its console.
    let at = workspace("built-vm");
    // The runner as it ships, and two filesystems somebody else made for it,
    // mounted by what they are (Q-114): one by its UUID, and a subvolume of a
    // btrfs one by its label. And a kiosk on its console, in text, with no
    // display server (Q-113).
    let configuration = at.join("runner.atomos.yaml");
    in_its_project(&at, VM_CONFIGURATION);
    std::fs::write(
        &configuration,
        format!(
            "{}\nmounts:\n  - path: /srv/cache\n    uuid: {CACHE_UUID}\n  \
             - path: /var/lib/builds\n    label: scratch\n    subvolume: builds\n\
             packages: [procps]\nusers:\n  - name: kiosk\n    service: true\nkiosk:\n  \
             user: kiosk\n  command: [/usr/bin/top, -b, -d, '5']\n  display: text\n",
            std::fs::read_to_string(VM_CONFIGURATION).expect("the example")
        ),
    )
    .expect("a writable configuration");
    let cache = filesystem(
        &at,
        "cache.img",
        &["/usr/sbin/mkfs.ext4", "-q", "-U", CACHE_UUID],
    );
    let scratch = at.join("scratch.root");
    std::fs::create_dir_all(scratch.join("builds")).expect("a subvolume's directory");
    let scratch = filesystem(
        &at,
        "scratch.img",
        &[
            "/usr/sbin/mkfs.btrfs",
            "-q",
            "-L",
            "scratch",
            "-r",
            &scratch.display().to_string(),
            "-u",
            "rw:builds",
        ],
    );
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    signing_keys(&at.join("keys"));
    let disk = build_from(&at, &configuration.display().to_string());
    assert_eq!(&disk[..4], b"QFI\xfb", "what came out is a qcow2 disk");
    let file = at.join("runner.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");

    // The same disk in every other format, which the hypervisors that take
    // them read as this one, byte for byte (Q-085).
    for (format, ending) in [("vmdk", "vmdk"), ("vpc", "vhd"), ("raw", "img")] {
        let compared = Command::new("qemu-img")
            .args(["compare", "-f", "qcow2", "-F", format])
            .arg(output(&at, "qcow2"))
            .arg(output(&at, ending))
            .output()
            .expect("qemu-img runs");
        assert!(
            compared.status.success(),
            "the {format} disk is not the qcow2 one: {}{}",
            String::from_utf8_lossy(&compared.stdout),
            String::from_utf8_lossy(&compared.stderr)
        );
    }

    let (sata, nvme) = (empty_disk(&at, "sata.img"), empty_disk(&at, "nvme.img"));
    let beside = [
        qemu::beside(&cache, Bus::Virtio, 0),
        qemu::beside(&scratch, Bus::Virtio, 1),
        qemu::beside(&sata, Bus::Sata, 2),
        qemu::beside(&nvme, Bus::Nvme, 3),
    ];
    // On a bench, which systemd takes for hardware: what runs on real
    // hardware alone runs, and is asked (V5).
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            identity: bench(&at),
            disks: [vec![booted_from(&started_from(&at))], beside.to_vec()].concat(),
            ..described(&at)
        },
    );
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));

    it_handed_over(&said);
    smartd_watches_both(&said);
    the_watchdog_is_kept(&said);
    assert!(
        said.contains("vda: vda1 vda2"),
        "the kernel did not find the ESP and the pool's partition:\n{}",
        tail(&said)
    );
    // Asked, and answered: not only claims that did not fail.
    for claim in ANSWERED_ON_ITS_DISK {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
    // The pool created on the partition the build marked as its member, at
    // this first start (Q-370), and nothing failed to start: every mount was
    // made, the pool's and both filesystems somebody else made.
    created_on_its_member(&said, "data", &file, "/dev/vda");
    nothing_failed_to_start(&said);
    every_claim_it_makes_about_itself(&said, &[], 30);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));

    // Booted once more, made to break what it claims (Q-230): the
    // filesystems somebody else made, the kiosk on its console.
    broken_again(&file, &beside, &at);
}

// --- a desktop session --------------------------------------------------------

#[test]
fn a_desktop_session_carries_its_manual_and_opens_it_in_the_browser() {
    // What F1 opens, on the machine it opens on (M12.16): a desktop session's
    // image carries the atomos Manual's HTML at /usr/share/doc/atomos/html,
    // and its own claims ask, as the machine is, that every page of the
    // manual's desktop part is there whole -- what it loads and links to,
    // and its search index -- and that a page handed to the desktop opens in
    // Chromium, as GIO resolves it. Booted once more, each claim is broken:
    // a page moved aside, the browser's program moved aside.
    let at = workspace("built-desktop");
    let configuration = at.join("runner.atomos.yaml");
    in_its_project(&at, VM_CONFIGURATION);
    std::fs::write(
        &configuration,
        format!(
            "{}\nusers:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
             desktop:\n  users: [ada]\n",
            std::fs::read_to_string(VM_CONFIGURATION).expect("the example")
        ),
    )
    .expect("a writable configuration");
    signing_keys(&at.join("keys"));
    let disk = built_with_its_manual(&at, &configuration.display().to_string());
    let file = at.join("runner.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            identity: bench(&at),
            disks: vec![booted_from(&started_from(&at))],
            ..described(&at)
        },
    );
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
    it_handed_over(&said);
    // Every page of the desktop part, and the browser, answered -- each line
    // read back as the daemon said it: what a page loads, its search index,
    // and what text/html opens in.
    let pages = atomos_config::schema::desktop::pages();
    for page in ["calculator", "clocks", "sound-recorder", "archive-manager"] {
        assert!(
            pages.contains(&format!("desktop/{page}.html")),
            "the manual's desktop part has no page for the {page}: {pages:?}"
        );
    }
    for page in &pages {
        let line = reported(&said)
            .into_iter()
            .find(|line| line.starts_with(&format!("TESTD ok desktop:manual/{page} ")))
            .unwrap_or_else(|| panic!("{page} was not answered:\n{}", tail(&said)));
        assert!(
            line.contains("and its search index, /usr/share/doc/atomos/html/searchindex"),
            "{line}"
        );
        println!("{line}");
    }
    let opens = reported(&said)
        .into_iter()
        .find(|line| line.starts_with("TESTD ok desktop:opens/text/html "))
        .unwrap_or_else(|| panic!("text/html was not answered:\n{}", tail(&said)));
    assert!(
        opens.contains(
            "text/html opens in chromium.desktop (/usr/share/applications/chromium.desktop), \
             which runs /usr/bin/chromium, the default /usr/share/applications/mimeapps.list names"
        ),
        "{opens}"
    );
    println!("{opens}");
    every_claim_it_makes_about_itself(&said, &[], 30);
    nothing_failed_to_start(&said);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));

    // Booted once more, made to break what it claims (Q-230).
    broken_again(&file, &[], &at);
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
    let at = workspace("built-kiosk");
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
    let image = build_for(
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
            display: Display::Vga,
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

// --- a machine that runs a network -------------------------------------------

#[test]
fn a_router_serves_its_network_to_a_machine_on_it() {
    // Q-052, Q-091, Q-116 and Q-119 end to end: a machine that runs two
    // networks, bound to its cards by its settings, and a second one on two
    // wires to it, which binds its own networks in its configuration, to the
    // PCI slots of its cards. Each bundles its two cards into a bond and the
    // two bonds agree on LACP over the wires, which carry both networks --
    // one untagged, one in VLAN 20. The router's Kea and Unbound start under
    // the drop-ins that confine them and answer on each: the client is handed
    // an address on both by Kea, and its way out on the one it says the
    // internet reaches in by, and the router resolves through itself.
    let router_at = workspace("built-router");
    let client_at = workspace("built-client");
    // What its hypervisor hands the router to open its vault by.
    let own = router_and_client_built(&router_at, &client_at);

    // Its two claims about the real world fail every round: not waited for.
    // The bond's agreement, which fails only before the client is up, is --
    // though its first round waits out the settling time for it: what the
    // daemon is told fails holds for the whole boot, and the round after the
    // cables come back has to wait for the bond to agree again, which is
    // what proves it does: told it failed, that round failed in a merge tier.
    let in_the_real_world = named(IN_THE_REAL_WORLD);
    let mut router = Machine::start(
        &enrolled_firmware(&router_at.join("keys"), &router_at),
        &router_at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&started_from(&router_at))],
            cards: vec![
                card(UPLINK_CARD, None, user_network()),
                card(PRIVATE_CARDS[0], None, wire(&router_at, 0, true)),
                card(PRIVATE_CARDS[1], None, wire(&router_at, 1, true)),
            ],
            credentials: std::iter::once(credential("atomos.vault", &own))
                .chain(qemu::failing(&in_the_real_world))
                .collect(),
            ports: vec![asked(&router_at)],
            ..described(&router_at)
        },
    );
    let router_said = plain(&router.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
    // The client once the router answers, so that what it is handed is the
    // router's and not a timeout's.
    let client = Machine::start(
        &enrolled_firmware(&client_at.join("keys"), &client_at),
        &client_at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&started_from(&client_at))],
            cards: vec![
                card(
                    CLIENT_CARDS[0],
                    Some(CLIENT_SLOTS[0]),
                    wire(&router_at, 0, false),
                ),
                card(
                    CLIENT_CARDS[1],
                    Some(CLIENT_SLOTS[1]),
                    wire(&router_at, 1, false),
                ),
            ],
            // On the router's wires: started where both workspaces are.
            directory: enclosing(&[&router_at, &client_at]),
            ..described(&client_at)
        },
    );
    let client_said = plain(&client.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));

    for said in [&router_said, &client_said] {
        it_handed_over(said);
        let failures: Vec<&str> = said
            .lines()
            .filter(|line| line.contains("Failed to start") && !line.contains("atomos-testd"))
            .collect();
        assert!(
            failures.is_empty(),
            "something failed to start: {failures:?}"
        );
    }
    every_claim_it_makes_about_itself(
        &router_said,
        &[ROUTER_NOT_BUILT_YET, IN_THE_REAL_WORLD].concat(),
        30,
    );
    every_claim_it_makes_about_itself(&client_said, &[], 20);
    cables_pulled_and_reset(&mut router);
}

// --- the same bytes twice ---------------------------------------------------

#[test]
fn the_same_configuration_built_twice_is_the_same_image() {
    // §13 as a standing check rather than a measurement: the flagship example,
    // built twice as it ships, each time in a cache of its own so that every
    // step runs again, is one file byte for byte -- and two records that say
    // the same thing but when. Here rather than in a test of its own because it
    // needs what the acceptance tests need: the archive, and a merge run's time.
    // One configuration is one machine of one project, signed with its keys:
    // the second build takes the first's, since what a build signs -- the UKI,
    // the loader and the OpenZFS modules it builds -- is part of its bytes.
    // Each its own version (Q-325): no version is in the image's bytes.
    // Both from one copy of the project, outside the source tree: the lock
    // list the first build writes beside it is the one the second takes.
    let first = workspace("reproducible-first");
    let second = workspace("reproducible-second");
    let flagship = flagship_in(&first).display().to_string();
    let mut one = built(&first, &flagship, false, None);
    the_keys_of(&first, &second);
    let other = built(&second, &flagship, false, None);
    if archive_state(&record_of(&first)) != archive_state(&record_of(&second)) {
        // Debian published between the two builds (Q-079): two archives, not
        // one configuration built twice. The first is built once more, now in
        // the state the second was built in.
        one = built(&first, &flagship, false, None);
        let (again, other_state) = (record_of(&first), record_of(&second));
        assert_eq!(
            archive_state(&again),
            archive_state(&other_state),
            "Debian's archive was published to twice while the two builds ran: in the state \
             the first was built again in, and in the second's"
        );
    }

    // When each was built is the one thing the two may say differently.
    assert_eq!(what_was_built(&first), what_was_built(&second));
    assert_eq!(what_was_listed(&first), what_was_listed(&second));
    // Compared after the records, which say what went into each -- a package
    // the archive moved past between the two builds is named there, where a
    // byte of the UKI says nothing: its first difference is the checksum in
    // its header, whatever changed below it.
    assert!(
        one == other,
        "two builds of one configuration, recorded alike, differ: {} and {} bytes, first at \
         byte {:?}, last at byte {:?}",
        one.len(),
        other.len(),
        one.iter().zip(&other).position(|(a, b)| a != b),
        one.iter().zip(&other).rposition(|(a, b)| a != b)
    );
    every_account_was_made_on_the_archive_s_day(&first);
    the_same_build_again_is_its_cache_s(&second, &flagship, &other);
    the_flagship_is_as_checked_out();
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
    let at = workspace("radio");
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
    // are the WLAN's own here.
    let (said, passed) = atomos_test_told(
        &configuration,
        &at,
        &[
            "--yes",
            "--leave-out",
            "disk",
            "--leave-out",
            "dns",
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
    let at = workspace("built-vaulted");
    // With the operator's own tests, which `atomos test` asks below: one
    // project and one build for both, so that the test's build is the
    // cache's.
    let configuration = vaulted(&at, |fixture| fixture + OPERATORS_TESTS_OF_THE_CLOCK);
    let (disk, own) = vaulted_built(&at, &configuration);
    assert_eq!(&disk[..4], b"QFI\xfb", "what came out is a qcow2 disk");
    the_sensor_is_handed_its_file(&at);
    let file = at.join("vaulted.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");

    let provider = its_provider(&at, Proof::Pap);
    let behind_the_provider = named(BEHIND_THE_PROVIDER);
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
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
    let at = workspace("built-kept");
    let configuration = kept_in_its_project(&at, |fixture| fixture);
    signing_keys(&at.join("keys"));
    let disk = built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = vault_secret(&at, "passphrase_kept");
    assert_ne!(own, PASSPHRASE, "the machine's passphrase is its own");
    let file = at.join("kept.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");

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
    let at = workspace("agent-restarted");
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
    let at = workspace("built-early");
    let configuration =
        kept_in_its_project(&at, |fixture| common::fixtures::kept_encrypted(&fixture));
    signing_keys(&at.join("keys"));
    let disk = built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = vault_secret(&at, "passphrase_kept");
    let file = at.join("early.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");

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
    let early = atomos_vault::EarlyKey::open(&sealed, &secrecy::SecretBox::from(own.clone()))
        .unwrap_or_else(|why| panic!("the early key the pool keeps: {why}"));
    let (again, kept) = boot("again");
    assert!(!again.contains("creating the pool"), "{}", tail(&again));
    assert_eq!(kept, sealed, "the second boot made another early key");
    assert_eq!(early.bytes().len(), 32);
}

#[test]
fn a_machine_asks_for_its_vault_s_passphrase_until_it_is_the_one() {
    // Q-115's other way: nobody hands the machine its passphrase, so it asks
    // on its console -- here the serial line -- through systemd's password
    // agents, and asks again when what was typed does not open the vault.
    let at = workspace("built-asking");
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
    let (disk, own) = vaulted_built(&at, &configuration);
    let file = at.join("asking.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");

    // A provider that asks for MS-CHAPv1 first, which no machine may agree
    // to: declined, and PAP taken where the machine asks for it.
    let provider = its_provider(&at, Proof::MsChapV1);
    let behind_the_provider = named(BEHIND_THE_PROVIDER);
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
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
    let at = workspace("bounded-login");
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
    let at = workspace("rights-diagnostics");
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
    let tty = Command::new("ssh")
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
    // And dora is let in still: the refusals were sshd's, of those keys.
    let (ended, state) = logged_in_as(DIAGNOSTICS, port, &diagnosing.here, "");
    assert!(ended, "dora was not let in after them: {state}");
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
    let gateway_at = workspace("built-gateway");
    let configuration = gateway_with_wireguard(&gateway_at);
    built_answering(
        &gateway_at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let prober_at = workspace("built-prober");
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
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&started_from(&gateway_at))],
            cards: gateway_cards,
            credentials: vec![credential("atomos.vault", &own)],
            // On the prober's wires: started where both workspaces are.
            directory: enclosing(&[&prober_at, &gateway_at]),
            ..described(&gateway_at)
        },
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
    let at = workspace("built-signed");
    let keys = at.join("keys");
    signing_keys(&keys);
    let key = keys.join("secure-boot-db.key");
    let configuration = changed_in_its_project(&at, SIGNED_CONFIGURATION, |fixture| fixture);
    built(&at, &configuration.display().to_string(), false, None);

    // The disk as the build wrote it, signed: it starts, and comes up.
    let shipped_at = at.join("shipped-machine");
    std::fs::create_dir_all(&shipped_at).expect("a directory for the machine");
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &shipped_at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&output(&at, "qcow2"))],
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
        &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
        atomos_engine::deliver::TestParts::default(),
    )
    .unwrap_or_else(|why| panic!("the image made from it for a test: {why}"));
    let signer = atomos_engine::secure_boot::Signer::new(
        &std::fs::read_to_string(&key).expect("the key"),
        &std::fs::read_to_string(keys.join("secure-boot-db.crt")).expect("the certificate"),
    )
    .unwrap_or_else(|why| panic!("the test's db key: {why}"));
    around(
        &started_from(&at),
        &signer.sign(fitted).expect("the test image, signed"),
        &listed_on(&output(&at, "qcow2")),
        Starting::Disk(&output(&at, "qcow2")),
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
    loads_the_openzfs_its_build_signed(&workspace("built-pooled"));
}

#[test]
fn a_machine_with_a_pool_seals_its_journal_and_a_changed_file_fails_its_verification() {
    // Q-439, decision 0083: the journal kept on the pool sealed from its
    // first file, the verification key escrowed to the project's
    // administrator at the first start and nowhere else on the machine,
    // held to the SHA-256 its console showed, opened off it with the
    // administrator's key, and every file verified with it by journalctl on
    // the machine -- the oracle -- sealed to its last entry and continuously,
    // until an entry's time is a microsecond off, which the seal alone
    // notices, or the key is another pair's. And a copy of the journal
    // verified off the machine by `atomos journal verify` itself (decisions
    // 0093 and 0095), the file journald writes proved to its last seal, and
    // a changed copy failing it, whatever it is named.
    seals_its_journal_against_a_changed_file(&workspace("built-sealed"));
}

// --- atomos test ------------------------------------------------------------

#[test]
fn atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one() {
    // Q-144 from the command line: the gateway's image as it ships, handed to
    // `atomos test` as a file, is booted -- as the image made from it for a
    // test, its own disk beside it (Q-184) -- beside the prober the command
    // builds for itself, a card on each wire, in the slots the image's
    // bindings name, and every claim it carries is answered, by the daemon
    // laid over it or from its networks.
    let at = workspace("atomos-test");
    let (gateway, own) = gateway_as_it_ships(&at);
    let image = output(&at, "qcow2");
    let before = std::fs::read(&image).expect("the image");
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
    // among them the two whose breakers no boot without a world can bite
    // (stage 3 at 0ee0371e): the world's forged answer refused, which must
    // first come through with checking disabled, and Kea serving nothing on
    // the network the gateway only joins, while it serves the others; and
    // the diagnostics principal's, its administrator's `full` holding the
    // right (decision 0096).
    let bitten = ["dns:refuses_forgeries", "networks:serves_nothing/uplink"];
    broken_and_mended(&said, &[&bitten[..], PRINCIPAL_CLAIMS].concat());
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
        std::fs::read(&image).expect("the image"),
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
    let at_byte = before
        .windows(line.len())
        .position(|window| window == line.as_bytes())
        .expect("the claim is in the image, as the UKI carries it");
    let mut tampered = before;
    tampered[at_byte..at_byte + untrue.len()].copy_from_slice(untrue.as_bytes());
    let tampered_at = at.join("tampered.qcow2");
    std::fs::write(&tampered_at, tampered).expect("written");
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
    refused_and_let_through(&workspace("threats"));
}

#[test]
fn a_router_on_a_pool_keeps_its_leases_and_its_threat_zones_through_a_reboot() {
    // Decision 0094, the review of 2026-12-16 (finding 5): each kept place
    // claimed to outlive the reboot, what it held there after it, and each
    // claim broken and mended.
    kept_through_a_reboot(&workspace("state-kept"));
}

#[test]
fn a_build_with_test_places_what_ships_and_then_tests_it() {
    // Q-185: `atomos build --test` is a build, then `atomos test` of the
    // first file it placed. What it places is the image that ships -- no
    // daemon in it, no test's command line -- every file the one its record
    // names; the image the test boots is made from it and kept in the cache.
    // And `atomos test` of the configuration builds the same image and tests
    // it, placing nothing beside the configuration.
    let at = workspace("build-and-test");
    let configuration = changed_in_its_project(&at, TESTED_CONFIGURATION, |fixture| fixture);
    // Every machine is tested under Secure Boot (M0.47): the build's keys
    // hold a db key.
    signing_keys(&at.join("keys"));
    let report = at.join("report.xml");
    let out = atomos_build(&at, &configuration.display().to_string(), None)
        .arg("--test")
        // Its claims broken by the tests that boot it as it ships.
        .args(["--leave-out", "breaking"])
        .arg("--testd")
        .arg(shipped("atomos-testd"))
        .arg("--report")
        .arg(format!("junit={}", report.display()))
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
        "every file the build placed is there, the UKI beside the disk tested:\n{said}"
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
    // Neither written to by the test, nor anything else beside them: the
    // disk, and what an update into the other slot is made of -- the UKI, the
    // system, its verity and the boot loader (decision 0061).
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
            "image.qcow2",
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
    let at = workspace("atomos-test-vault");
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
        // machine's passphrase and the key its receiver of pushed versions
        // answers with -- a project with an administrator pushes versions
        // (decision 0098) -- and nothing else; the machine's own vault is
        // beside its keys.
        assert_ne!(std::fs::read(&vault).expect("the vault"), before);
        let listed = atomos_typed(
            &["vault".as_ref(), "list".as_ref(), project.as_os_str()],
            &[],
        );
        let receiver = atomos_config::schema::vault::receiver_entry("kept");
        assert!(
            listed.contains("passphrase_kept")
                && listed.contains(&receiver)
                && listed.contains("Entries  2"),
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
    let at = workspace("dials-again");
    let configuration = changed_in_its_project(&at, DIALLING_CONFIGURATION, |fixture| fixture);
    let named = configuration.as_os_str();
    admitted(named);
    atomos_typed(
        &["vault".as_ref(), "set".as_ref(), named, "isp".as_ref()],
        &[PASSPHRASE, "the ISP's password"],
    );
    // A machine of a project whose vault its hypervisor opens: built with
    // the project's passphrase, its own vault opened by its own.
    let disk = built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = vault_secret(&at, "passphrase_dialing");
    let file = at.join("dialing.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");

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
    let at = workspace("atomos-test-provider");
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

// --- the system in its slot, a bit flipped ----------------------------------

#[test]
fn a_flipped_bit_in_the_system_is_repaired_by_its_parity_and_the_machine_starts() {
    // Decision 0061, stage 3: one bit of the system's first block -- the
    // squashfs's superblock, read as the root is mounted -- flipped on the
    // disk. dm-verity finds the block does not hash to the tree, the parity
    // on the verity partition repairs it, and the kernel says so; the
    // machine starts, and every claim holds, the root's among them.
    let at = workspace("flipped-bit");
    let disk = with_its_system_spoiled(&at, |system| system[0x200] ^= 0x01);
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            disks: vec![booted_from(&disk)],
            ..described(&at)
        },
    );
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    it_handed_over(&said);
    assert!(
        said.contains("verity-fec") && said.contains("corrected"),
        "the kernel did not say it repaired the block:\n{}",
        tail(&said)
    );
    every_claim_it_makes_about_itself(&said, &[], 10);
}

#[test]
fn a_system_spoiled_past_its_parity_is_refused_and_the_machine_says_so() {
    // Decision 0061, stage 3: every byte of the system changed, past what
    // two roots of parity repair -- each codeword wrong in every byte. Under
    // the policy the table is loaded with -- dm-verity's own, no restart and
    // no panic -- a block that is neither the tree's nor repairable is an
    // I/O error: the root is never mounted, and the init says why and stops,
    // at the rescue shell a test image asks for.
    let at = workspace("spoiled-system");
    let disk = with_its_system_spoiled(&at, |system| {
        for byte in system.iter_mut() {
            *byte ^= 0xff;
        }
    });
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            disks: vec![booted_from(&disk)],
            ..described(&at)
        },
    );
    let said = plain(&machine.until_any(
        &["A rescue shell was asked for", "TESTD summary"],
        Timeout::Boot.duration(),
    ));
    assert!(
        !said.contains("TESTD summary"),
        "a spoiled system was started:\n{}",
        tail(&said)
    );
    assert!(
        said.contains("is corrupted"),
        "dm-verity did not refuse the block:\n{}",
        tail(&said)
    );
    assert!(
        said.contains("cannot start this system")
            && said.contains("while: mounting the root filesystem"),
        "the init did not say what it could not do:\n{}",
        tail(&said)
    );
}

#[test]
fn a_version_pushed_into_the_other_slot_starts_and_is_marked_good() {
    // Decisions 0061, 0067 and 0098, stage 3: a newer version pushed with
    // `atomos publish`, written, started by systemd-boot after the restart,
    // marked good, kept -- and the publication waits for it.
    pushed_started_and_marked_good("slot-update", atomos_image::sector::Size::Bytes512);
}

#[test]
fn a_version_pushed_onto_a_disk_of_4096_byte_sectors_starts_and_is_marked_good() {
    // Decision 0133: an update is unaffected by the disk's sectors -- the
    // daemon reads the table in the disk's own, writes the free slot through
    // its partition and its ESP through the kernel's FAT -- on a disk laid
    // out in 4096-byte sectors and presented to the machine in them.
    pushed_started_and_marked_good("slot-update-4kn", atomos_image::sector::Size::Bytes4096);
}

/// A newer version pushed onto a machine whose disk is laid out in, and
/// presented in, `sector` sectors: written, started after the restart,
/// marked good and kept, the publication waiting for it.
fn pushed_started_and_marked_good(name: &str, sector: atomos_image::sector::Size) {
    let at = workspace(name);
    let update = updated_on(&at, Update::AsBuilt, sector);
    let Started { machine, port } = update.started(&at);
    let line = |version: &str| format!("atomos-init: the version is {version}");
    let (before, started) = (line(&update.before), line(&update.after));
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publishing = update.publishing(port);
    let said = plain(&machine.waiting_for(Timeout::Scenario.duration(), |said| {
        let said = plain(said);
        said.contains(&started) || said.matches(&before).count() > 1
    }));
    let (first, after) = (said.find(&before), said.find(&started));
    let again = format!(
        "restarted into {} again, not {}",
        update.before, update.after
    );
    assert!(after.is_some(), "{again}:\n{}", tail(&said));
    assert!(first.is_some() && first < after, "{}", tail(&said));
    let wrote = format!(
        "{}, pushed and signed by tester, is written into",
        update.after
    );
    assert!(said.contains(&wrote), "{}", tail(&said));
    let said = machine.waiting_for(Timeout::Boot.duration(), |said| {
        after_the_last(&plain(said), &started).contains("TESTD summary")
    });
    let booted = after_the_last(&plain(&said), &started).to_owned();
    held_with_the_updater(
        &booted,
        &[
            "updates:slot",
            "updates:blessed",
            "updates:floor",
            "updates:recorded",
            "updates:unpinned",
            "target:root/slot",
        ],
    );
    assert!(
        !booted.contains("reboot: Restarting system"),
        "{}",
        tail(&booted)
    );
    assert_eq!(writes_said(&plain(&said)), 1);
    let (published, publication) = publishing.ended(Timeout::Scenario.duration());
    assert!(published, "{publication}");
    assert!(
        publication.contains(&format!(
            "flipped runs {}, proven and marked good",
            update.after
        )),
        "{publication}"
    );
}

#[test]
fn a_version_pushed_that_never_starts_falls_back_to_the_version_before_said() {
    // Decisions 0061, 0067 and 0098, stage 3: a version spoiled past its
    // parity, its record holding it, pushed; each start fails, and PID 1
    // starts the machine again itself after a minute -- as a machine does,
    // the rescue shell a test image asks for not started on trial: after
    // three, the version before, kept, and the publication says it fell
    // back.
    let at = workspace("slot-fallback");
    let update = updated(&at, Update::Spoiled);
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publishing = update.publishing(port);
    fell_back_after_three_tries(&update, &machine);
    let (published, publication) = publishing.ended(Timeout::Scenario.duration());
    assert!(!published, "{publication}");
    assert!(
        publication.contains(&format!("flipped fell back to {}", update.before)),
        "{publication}"
    );
}

#[test]
fn atomos_install_beside_another_system_leaves_its_partition_as_it_was_and_starts() {
    // Decision 0061, stage 3: a disk holding another system -- its ESP, its
    // own filesystem -- and atomos installed beside it, a machine without a
    // pool: the other system's partition is the same bytes after, and the
    // disk starts atomos, every claim holding.
    let at = workspace("atomos-install-beside");
    let (disk, keys, theirs, theirs_at) = installed_beside_another_system(&at);
    assert!(
        read_at(&disk, theirs_at, &theirs) == theirs,
        "their partition changed"
    );
    // Under the keys it was installed with, whose db certificate signed its
    // boot loader (commit 91718bcc).
    let keys = keys.display().to_string();
    let (said, passed) = atomos_test_told(
        &disk,
        &at,
        &[
            "--keys",
            &keys,
            "--yes",
            "--leave-out",
            "breaking",
            "--leave-out",
            "disturbing",
        ],
        &[],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    // Its disk, which the run starts from beneath an overlay, never written
    // to; and the prober, started from its own disk the same way, holding
    // its own claims.
    the_prober_held_its_own_claims(&said);
    assert!(
        read_at(&disk, theirs_at, &theirs) == theirs,
        "their partition changed"
    );
}

#[test]
fn every_claim_the_flagship_makes_fails_when_broken() {
    // Q-230: the flagship example booted once with `atomos.break`. Every
    // claim that held is broken, asked again -- it must fail -- mended, and
    // asked a third time -- it must hold again. None may hold while broken,
    // none be left unmended, and none be without a breaker: a claim its
    // module says is unbreakable says why.
    let at = workspace("breaking");
    build_the_image(&at);
    let fitted = signed_as_built(
        &at,
        atomos_engine::deliver::tested(
            &std::fs::read(output(&at, "efi")).expect("the UKI"),
            &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
            atomos_engine::deliver::TestParts {
                shadow: None,
                breaking: true,
                short: false,
                aired: &[],
            },
        )
        .unwrap_or_else(|why| panic!("the image made from it for a test: {why}")),
    );
    // On a disk around it, the system in its slot (decision 0061), started
    // as the flagship that holds every claim is
    // (`a_configuration_becomes_a_machine_that_starts`): its pool `system`
    // on the two disks the installer marks and lists, which the machine
    // creates at its first start (Q-370) -- what keeps Kea's leases, the
    // journal and the fetcher's state -- so that every claim which holds
    // there is broken here, and nothing fails here that holds there.
    let members = pool_disks(&at, "system", 2);
    let disk = at.join("breaking.qcow2");
    around(
        &disk,
        &fitted,
        pool_listed("system", 2).as_bytes(),
        Starting::Built(&output(&at, "efi")),
    );
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            disks: beside_its_own(&disk, &members),
            ..described(&at)
        },
    );
    let said = plain(&machine.until(&["TESTD broken summary"], Timeout::Scenario.duration()));
    // What the holding flagship fails, for the reasons it is excused there,
    // and nothing else: its pool created, the fetcher started.
    assert!(
        said.contains("creating the pool system on mirror "),
        "the pool was not created on its two disks:\n{}",
        tail(&said)
    );
    broke_as_it_should(&said, NOT_BUILT_YET);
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
    let at = workspace("variants");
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
fn a_machine_is_pulled_raw_by_its_hub_and_restored_from_it_read_whole() {
    // Q-454 on real ZFS and a real sshd: `files`, its pool encrypted, tested
    // as its project's test tests it, the prober standing for `keeper`, its
    // hub -- with the hub's own keys from its vault. Asked to list, the
    // prober pulls through the machine's endpoint, an sshd run as its own
    // account whose one program sends raw: the newest snapshot as a step
    // from the one before's bookmark, and whole. `backup:restorable` takes a
    // snapshot, fetches the pool back as of one moment from the prober,
    // holds each dataset to a bookmark of its own and reads every file with
    // the pool's key; `backup:moment` holds each to the moment marker it
    // carries. The breaking run asks each claim broken: the stream a fetch
    // receives with a byte turned, which ZFS refuses; an older snapshot
    // handed back under the newest's name, whose marker names its own
    // moment, which the check refuses; a plain send granted to the
    // endpoint's account, which `send:encrypted` refuses otherwise; and a
    // snapshot of the journal's sealing key, which nothing may take.
    let at = workspace("atomos-test-backup");
    let project = with_its_vault(
        BACKED_UP,
        &[
            "atomos.project.yaml",
            "keeper.atomos.yaml",
            "files.atomos.yaml",
        ],
        &at.join("backed-up"),
    );
    let (said, passed) = atomos_test_told(
        &project.join("files.atomos.yaml"),
        &at,
        &["--yes", "--leave-out", "disturbing"],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(said.contains("Test passed"), "{said}");
    assert!(said.contains("Breaking passed"), "{said}");
    for claim in [
        "backup:endpoint",
        "backup:snapshotted/data",
        "backup:raw_only/data",
        "backup:restorable/data",
        "backup:moment/data",
        // Its journal sealed, and the sealing key's dataset neither listed
        // nor snapshotted nor delegated: broken by a snapshot of it.
        "journal:sealing_key_never_snapshotted",
        // Nobody runs `lab`, its way out to nothing, and `files` holds a
        // fixed address on it: told no name server, it asks nobody.
        "dns:the_machine_asks_nobody",
    ] {
        assert_eq!(held_when_first_told(&said, claim), 1, "{claim}:\n{said}");
    }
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
    // The desk is named as long as a machine may be, a DNS label's 63
    // bytes, and the cache lies deeper than a socket's address holds: every
    // socket of the run -- the desk's beside the router among them, in the
    // run's `beside` -- has a path no address holds, which `atomos test`
    // once refused as "path must be shorter than SUN_LEN" (2026-12-17).
    let at = workspace("atomos-test-project");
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
    let deep = at.join("a-cache-that-lies-deeper-than-a-socket-s-address-holds".repeat(2));
    assert!(deep.join("cache").as_os_str().len() > atomos_qemu::directory::ADDRESS_LENGTH);
    let (said, passed) = atomos_test_told(
        &project,
        &deep,
        &["--yes", "--leave-out", "breaking", "--leave-out", "disk"],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(said.matches("Test passed").count(), 2, "{said}");
    assert_eq!(said.matches("Disturbing passed").count(), 2, "{said}");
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
    ] {
        assert_eq!(
            held_when_first_told(&said, claim),
            times,
            "{claim}:\n{said}"
        );
    }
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
    let at = workspace("atomos-test-behind");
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
fn atomos_install_writes_a_machine_onto_its_disk_and_the_disk_boots() {
    // V4, the installer's command-line path (docs/planning/the-installer.md's
    // 5a): the machine built bound to its settings, its pool's disk -- a file
    // standing for it, named by its serial -- written as a disk of its own,
    // the system in slot A, and booted as `atomos test` boots a disk image:
    // every claim holds on what was installed.
    installed_and_booted("atomos-install", atomos_image::sector::Size::Bytes512);
}

#[test]
fn atomos_install_lays_a_disk_of_4096_byte_sectors_out_in_its_own_and_the_disk_boots() {
    // Decision 0133: the installer lays a disk out in the disk's own logical
    // sectors -- its GPT counted in them, its ESP's FAT built in them -- a
    // disk of 4096-byte sectors as one of 512, by the one path; and the
    // firmware, the kernel and every claim on it read it in them, the disk
    // presented to the machine in 4096-byte sectors.
    installed_and_booted("atomos-install-4kn", atomos_image::sector::Size::Bytes4096);
}

/// `atomos install` of the installed fixture onto a disk that is a file,
/// laid out in `sector` sectors (`--sector-size`, given only where they are
/// not 512, the default), its build-PC warning
/// said, and the disk booted in those sectors by `atomos test`: every
/// claim holds.
fn installed_and_booted(name: &str, sector: atomos_image::sector::Size) {
    let at = workspace(name);
    let project = at.join("box");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in ["atomos.project.yaml", "box.atomos.yaml", "settings.yaml"] {
        std::fs::copy(Path::new(INSTALLED).join(file), project.join(file)).expect("the fixture");
    }
    // Its db key where the project keeps it, which the install signs with.
    every_machine_keyed(&project);
    shared_with_every_test(&at.join("cache"));
    // A boot disk holds the ESP and both slots before its pool (decision
    // 0061): sparse, so it takes on the host what was written.
    let disk = at.join("disk.raw");
    std::fs::File::create(&disk)
        .and_then(|file| file.set_len(24 << 30))
        .expect("a disk of twenty-four gibibytes");
    let named = format!("TEST-DISK-1={}", disk.display());
    let (machine, settings) = (
        project.join("box.atomos.yaml"),
        project.join("settings.yaml"),
    );
    let (cache, programs) = (at.join("cache"), every_program("install"));
    let bytes = sector.bytes().to_string();
    let mut arguments: Vec<&std::ffi::OsStr> = vec![
        "install".as_ref(),
        machine.as_os_str(),
        "--settings".as_ref(),
        settings.as_os_str(),
        "--disk".as_ref(),
        named.as_ref(),
        "--cache".as_ref(),
        cache.as_os_str(),
    ];
    // 512 where nothing is said: only a disk of other sectors is named so.
    if sector != atomos_image::sector::Size::Bytes512 {
        arguments.extend([std::ffi::OsStr::new("--sector-size"), bytes.as_ref()]);
    }
    arguments.extend(programs.iter().map(std::ffi::OsString::as_os_str));
    let said = atomos_installed(&arguments);
    assert!(said.contains("Installed"), "{said}");
    assert!(said.contains("Read every disk back"), "{said}");
    // Installed from the build PC onto a disk that is a file: the hardware
    // selection is the machine's settings', and said to be not detected
    // here, with what to check on the machine (decision 0133).
    assert!(
        said.contains("hardware-selection-not-detected")
            && said.contains("was NOT DETECTED on the machine installing it")
            && said.contains("the disks are for another machine"),
        "the build PC's install did not say its selection was not detected:\n{said}"
    );
    // Laid out in the sectors asked for: the GPT's header in the second of
    // them, the ESP's FAT counting in them.
    assert_eq!(
        atomos_image::read::sector(&disk).expect("a disk laid out"),
        sector,
        "the disk's sectors"
    );
    let esp = atomos_image::read::esp(&disk).expect("the disk's ESP");
    assert_eq!(esp.sector, sector, "the ESP's sectors");
    // What was installed is what the firmware starts: the UKI on the disk's
    // ESP, the machine's ID beside it.
    let read = atomos_image::read::image(&disk).expect("a disk image with a UKI");
    assert_eq!(read.format, atomos_image::read::Format::Raw);
    // Under the keys it was installed with, whose db certificate signed its
    // boot loader (commit 91718bcc).
    let keys = machine_keys(&project, "box").display().to_string();
    let (said, passed) = atomos_test_told(
        &disk,
        &at,
        &[
            "--keys",
            &keys,
            "--yes",
            "--leave-out",
            "breaking",
            "--leave-out",
            "disturbing",
        ],
        &[],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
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
            "\nskipped: the long run is the release tier's: an hour, the machine's processor \
             emulated"
        );
        return;
    }
    let at = workspace("atomos-test-long-run");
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
    for left in ["cables", "dhcp", "dns", "disk", "reset", "reboot"] {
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
    let at = workspace("atomos-test-linked");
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
    let at = workspace("atomos-test-uplinks");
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
    let at = workspace("atomos-test-linked-uplinks");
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
    let at = workspace("atomos-test-sampled");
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
    let (said, passed) = atomos_test_told(
        &project.join("desk.atomos.yaml"),
        &at,
        &["--yes", "--leave-out", "breaking"],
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
