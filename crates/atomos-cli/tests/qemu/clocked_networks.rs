// SPDX-License-Identifier: Apache-2.0

//! A version on trial and the networks it starts on (the brief
//! trialnetwork; roadmap M9.98): a network that never answers fails no
//! version's trial, and the boot's check of a version's own networks
//! (REQ-UPDATE-247) fails one whose profile is none for its card, never one
//! whose cable is out. The machine is [`super`]'s saved one, built on trial
//! and started as [`super::trial::started_unanswered`] or
//! [`super::trial::started_offline`] starts it.
//!
//! Technique: fault injection -- a link whose peer never answers, a cable
//! out, a profile that is none for its card -- and a measurement of how far
//! a reflecting router's trial comes before its wait for the network
//! fails. Oracles: the console's units, `systemctl` asked over SSH, the
//! boot's assessment and the check's own lines.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::trial::{
    MARKED_GOOD, NOT_COMPLETE, assessed, built_on_trial, marked_good_without_waiting_for_the_clock,
    started_offline, started_unanswered, the_uplink_s_link,
};
use super::{SAVED_CONFIGURATION, memory_on_trial};
use crate::acceptance::booted::tail;
use crate::acceptance::building::{built_answering, signing_keys, started_from};
use crate::acceptance::pooled::as_root;
use crate::acceptance::vaulted::{PASSPHRASE, admitted};
use crate::acceptance::vm::{changed_in_its_project, root_logs_in};

/// Verifies: REQ-UPDATE-245. Technique: fault-injection. Oracle: observation.
#[test]
fn a_version_on_trial_whose_network_never_answers_is_marked_good() {
    let _machines = qemu::declared(Machines::of(1, memory_on_trial(), Display::OF_A_MACHINE));
    // The brief trialnetwork (the coordinator's ruling of 2026-12-26 17:36
    // under the owner's rule D-20261226-1701, item 1; decision 0061
    // unchanged) -- no unit `multi-user.target` or `graphical.target` waits
    // for may wait for the network: a version on trial whose card has a
    // link and whose DHCP server never answers -- a hotel's socket -- is
    // marked good, and no unit failed. Before,
    // `NetworkManager-wait-online.service` failed after its minute,
    // `multi-user.target` waited for it through the time service's
    // `After=network-online.target`, and `systemd-boot-check-no-failures`
    // marked the boot bad (decision 0078, amended 2026-12-26). Apart from
    // the cable pulled, which
    // `a_version_on_trial_offline_is_marked_good_without_waiting_for_the_clock_and_raises_its_minimum_later`
    // holds. The fault injected: a peer on the card's wire that hears every
    // frame and answers none. What is observed: the console (no unit failed
    // before the assessment, the boot not left incomplete),
    // `systemd-bless-boot`'s status, the card's carrier and addresses as the
    // kernel says them. How long the boot took, and what
    // became of `NetworkManager-wait-online.service` after it, are
    // printed, never judged (CONTRIBUTING.md §5d rule 45).
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = changed_in_its_project(&at, SAVED_CONFIGURATION, |fixture| fixture);
    let version = built_on_trial(&at, &configuration, (false, true));
    let installed = crate::acceptance::slots::days_before(&version, 2);
    let root = at.join("keys/ssh-root");
    let (machine, port, _peer) = started_unanswered(&at, 0, false);
    let said = plain(&machine.waiting_for(
        &format!("{MARKED_GOOD}, or {NOT_COMPLETE}"),
        Timeout::Boot.duration(),
        |said| assessed(said),
    ));
    let failed: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("Failed with result") || line.contains("Failed to start"))
        .collect();
    assert!(
        failed.is_empty(),
        "units failed before the boot's assessment: {failed:?}\n{}",
        tail(&said)
    );
    marked_good_without_waiting_for_the_clock(
        &said,
        (&machine, port, &root),
        ("the start on a network that never answers", &installed),
    );
    assert_eq!(
        the_uplink_s_link(port, &root),
        ["1", "0"],
        "the card has its link, and no address: nothing answered its DHCP"
    );
    // What item 5 rests on, which in this image depends on no moment:
    // nothing pulls `network-online.target` in, so `NetworkManager-wait-
    // online.service` never ran -- never entered its active state -- and
    // nothing failed by the time the machine is asked.
    let wait = as_root(
        port,
        &root,
        "systemctl show -P ActiveEnterTimestampMonotonic NetworkManager-wait-online.service; \
         systemctl show -P ActiveState network-online.target",
    );
    assert_eq!(
        wait.split_whitespace().collect::<Vec<_>>(),
        ["0", "inactive"],
        "the wait for the network never ran, nor its target"
    );
    let failed = as_root(port, &root, "systemctl --failed --no-legend --plain");
    assert_eq!(failed.trim(), "", "no unit failed");
}

/// [`SAVED_CONFIGURATION`] made a router that reflects: two networks it
/// provides, each tagged on the card its time servers are behind, the
/// first's clients allowed to the second, whose announcements its
/// reflectors pass on to them (roadmap M5.68), the resolvers it forwards
/// to named; a machine that provides networks never sleeps, which follows
/// and is not written (Q-518); its pool's lack of a mirror acknowledged,
/// as the disk is thrown away with the test.
fn reflecting(fixture: &str) -> String {
    let uplink = "    tagged: false\n  - network: lan\n";
    let acknowledged = "    because: the test's disk is thrown away with the test\n";
    assert!(
        fixture.contains(uplink)
            && fixture.contains(acknowledged)
            && fixture.contains("\nsleep: allowed"),
        "the saved machine's networks, its acknowledgements and its sleep"
    );
    let mut kept = String::new();
    for line in fixture.lines().filter(|line| !line.starts_with("sleep: ")) {
        kept.push_str(line);
        kept.push('\n');
    }
    kept
        .replacen(
            uplink,
            "    tagged: false\n  - network: guests\n    role: provider\n    socket: \
             pci-0000:00:10.0\n    tagged: true\n  - network: things\n    role: provider\n    \
             socket: pci-0000:00:10.0\n    tagged: true\n  - network: lan\n",
            1,
        )
        .replacen(
            acknowledged,
            &format!(
                "{acknowledged}  - warning: pool-without-integrity\n    subject: data\n    \
                 digest: 0b90201bbd7298f00fca8b9b47c7ee2e19b209178df6839969089998e808affd\n{acknowledged}"
            ),
            1,
        )
        + "\nfirewall:\n  routes:\n    - from: guests\n      to: things\n\ndns:\n  upstream: \
           [9.9.9.9, 149.112.112.112]\n"
}

/// The project in `at` of [`reflecting`]'s machine: its domain, the two
/// networks it provides, its threat feeds, and its Management Plane on it --
/// which a router that only serves networks no longer asks
/// (D-20261229-2348-3), written so that the measurement boots the machine
/// roadmap M9.98 recorded, on the plane's floor.
fn reflecting_s_project(at: &Path) {
    let project = at.join(atomos_config::project::FILE);
    let declared = std::fs::read_to_string(&project).expect("the project");
    let lan = "  - name: lan\n    internet: none\n";
    assert!(
        declared.contains(lan) && declared.contains("name: saved\n"),
        "the project's name and networks"
    );
    let declared = declared
        .replacen("name: saved\n", "name: saved\ndomain: home.arpa\n", 1)
        .replacen(
            lan,
            &format!(
                "{lan}  - name: guests\n    internet: none\n    range: 192.168.21.0/24\n    \
                 vlan: 21\n  - name: things\n    internet: none\n    range: 192.168.22.0/24\n    \
                 vlan: 22\n"
            ),
            1,
        );
    std::fs::write(
        &project,
        format!("{declared}threats:\n  - feed: feodo\n  - feed: drop\nplane: saved\n"),
    )
    .expect("the project of the router");
}

/// The moments, in microseconds of the boot's monotonic clock, at which
/// systemd says, through `port` by the key `root`: `boot-complete.target`
/// reached, `NetworkManager.service` started, and
/// `NetworkManager-wait-online.service` started and ended -- with its
/// result.
fn the_wait_for_the_network(port: u16, root: &Path) -> Vec<String> {
    as_root(
        port,
        root,
        "systemctl show -P ActiveEnterTimestampMonotonic boot-complete.target; \
         systemctl show -P ExecMainStartTimestampMonotonic NetworkManager.service; \
         systemctl show -P ExecMainStartTimestampMonotonic NetworkManager-wait-online.service; \
         systemctl show -P ExecMainExitTimestampMonotonic NetworkManager-wait-online.service; \
         systemctl show -P Result NetworkManager-wait-online.service",
    )
    .split_whitespace()
    .map(str::to_owned)
    .collect()
}

/// Verifies: REQ-UPDATE-245. Technique: fault-injection. Oracle: observation.
#[test]
#[ignore = "a measurement: run it with --ignored when how far a router's trial comes before the wait for the network fails is in question (roadmap M9.98)"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_reflecting_router_on_trial_whose_uplink_never_answers_is_assessed_before_its_wait_fails() {
    let _machines = qemu::declared(Machines::of(1, memory_on_trial(), Display::OF_A_MACHINE));
    // The brief trialnetwork, item 5, and its review (finding 5): where a
    // unit waited for by no target -- here the reflectors -- pulls
    // `network-online.target` in, `NetworkManager-wait-online.service`
    // runs, and on a network that never answers fails after its minute; a
    // failure before the boot's assessment fails the version's trial, one
    // after it is no part of it. A measurement, run by hand on a quiet
    // machine (CONTRIBUTING.md §5d rules 33 and 45): how far the
    // assessment comes before the wait fails is how fast the machine
    // boots, which a shared machine's load decides; recorded in roadmap
    // M9.98. The fault injected: a peer on the uplink's wire that hears
    // every frame and answers none. Judged: the version marked good, the
    // reflectors running, the wait's failure after the assessment; the
    // margin printed.
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration =
        changed_in_its_project(&at, SAVED_CONFIGURATION, |fixture| reflecting(&fixture));
    reflecting_s_project(&at);
    built_on_trial(&at, &configuration, (false, true));
    let root = at.join("keys/ssh-root");
    let (machine, port, _peer) = started_unanswered(&at, 0, false);
    let said = plain(&machine.waiting_for(
        &format!("{MARKED_GOOD}, or {NOT_COMPLETE}"),
        Timeout::Boot.duration(),
        |said| assessed(said),
    ));
    let failed: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("Failed with result") || line.contains("Failed to start"))
        .collect();
    assert!(
        failed.is_empty() && said.contains(MARKED_GOOD) && !said.contains(NOT_COMPLETE),
        "the version on trial was not marked good, units failed before the boot's \
         assessment: {failed:?}\n{}",
        tail(&said)
    );
    let failed = "NetworkManager-wait-online.service: Failed with result";
    let said = plain(
        &machine.waiting_for(failed, Timeout::Boot.duration(), |said| {
            plain(said).contains(failed)
        }),
    );
    root_logs_in(&machine, port, &root);
    let reflecting = as_root(
        port,
        &root,
        &format!(
            "systemctl is-active {} {}",
            atomos_config::reflection::MDNS_UNIT,
            atomos_config::reflection::SSDP_UNIT
        ),
    );
    assert_eq!(
        reflecting.split_whitespace().collect::<Vec<_>>(),
        ["active", "active"],
        "the reflectors run, after the wait for the network\n{}",
        tail(&said)
    );
    let moments = the_wait_for_the_network(port, &root);
    let at_moment = |index: usize| -> Duration {
        Duration::from_micros(
            moments
                .get(index)
                .and_then(|moment| moment.parse().ok())
                .unwrap_or_else(|| panic!("a moment of systemd's: {moments:?}")),
        )
    };
    let (complete, manager, ended) = (at_moment(0), at_moment(1), at_moment(3));
    assert_eq!(
        moments.get(4).map(String::as_str),
        Some("exit-code"),
        "{moments:?}"
    );
    assert!(
        ended > complete,
        "the wait for the network failed before the boot's assessment: {moments:?}"
    );
    eprintln!(
        "a reflecting router on a network that never answers: boot-complete.target at \
         {complete:?}, NetworkManager started at {manager:?}, its wait for the network failed \
         at {ended:?} -- the assessment {:?} before it",
        ended.saturating_sub(complete)
    );
}

/// What [`SAVED_CONFIGURATION`]'s file says of the networks versions are
/// pushed from, and what the boot's check of a version's own networks
/// tests give it instead: `uplink` beside `lan`, so that the network whose
/// wire the test holds is one the check asks NetworkManager about
/// (REQ-UPDATE-247).
const PUSHED_FROM_LAN: &str = "updates:\n  reachable_from: [lan]\n";
const PUSHED_FROM_BOTH: &str = "updates:\n  reachable_from: [lan, uplink]\n";

/// The unit of the boot's check of a version's own networks.
const THE_NETWORKS_CHECK: &str = "atomos-update-networks.service";

/// What `atomos-update trial` says as it leaves its reason to start the
/// machine again: a version on trial whose boot did not complete
/// (`acceptance::slots`'s own words for it).
const STARTED_AGAIN: &str = "[trial-fall-back] the version that runs is on trial, and its boot \
                             did not complete: the machine starts again, a try counted off";

/// [`SAVED_CONFIGURATION`] with versions pushed from `uplink` too, `changed`
/// further, in `at`'s project -- `uplink` given the range its receiver's
/// port is accepted from, as a network the internet is behind needs one
/// for an inward service, and declared as `declared` makes it: the
/// machine's file.
fn pushed_from_its_uplink(
    at: &Path,
    changed: impl FnOnce(String) -> String,
    declared: &str,
) -> PathBuf {
    let file = changed_in_its_project(at, SAVED_CONFIGURATION, |fixture| {
        assert!(fixture.contains(PUSHED_FROM_LAN), "{fixture}");
        changed(fixture.replacen(PUSHED_FROM_LAN, PUSHED_FROM_BOTH, 1))
    });
    let project = at.join(atomos_config::project::FILE);
    let written = std::fs::read_to_string(&project).expect("the project");
    assert!(written.contains(UPLINK), "the fixture declares {UPLINK}");
    std::fs::write(&project, written.replacen(UPLINK, declared, 1)).expect("the project");
    file
}

/// The saved machine's project's network `uplink`, as its fixture
/// declares it, with the range an inward service on it is accepted from,
/// and that as a WLAN: what the breaker of the check of a version's own
/// networks makes of it.
const UPLINK: &str = "  - name: uplink\n    internet: outbound\n";
const UPLINK_RANGED: &str = "  - name: uplink\n    internet: outbound\n    range: 10.0.2.0/24\n";
const UPLINK_A_WLAN: &str = "  - name: uplink\n    internet: outbound\n    range: \
                             10.0.2.0/24\n    wifi:\n      ssid: Hotel\n      passphrase: \
                             vault:uplink-wifi\n";

/// What the check said, and how NetworkManager brought each card up,
/// asked as root through `port` by the key `root` once the boot was
/// assessed: the check's journal, and NetworkManager's lines of each
/// device's state with their moments of the boot, and the moment it
/// started -- the measurement the check's bound comes from
/// (`atomos_update::networks::PATIENCE`), printed, never judged
/// (CONTRIBUTING.md §5d rule 45).
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_networks_check_s(port: u16, root: &Path) -> String {
    let said = as_root(
        port,
        root,
        &format!(
            "journalctl -b -o short-monotonic --no-pager -u {THE_NETWORKS_CHECK}; \
             systemctl show -P ExecMainStartTimestampMonotonic,ActiveState,Result \
             NetworkManager.service {THE_NETWORKS_CHECK} | tr '\\n' ' '; echo; \
             journalctl -b -o short-monotonic --no-pager -u NetworkManager.service \
             | grep -E 'state change|carrier'"
        ),
    );
    eprintln!(
        "the boot's check of the version's own networks, and NetworkManager's devices:\n{said}"
    );
    said
}

/// Verifies: REQ-UPDATE-247. Technique: fault-injection. Oracle: observation.
#[test]
fn a_version_on_trial_whose_update_network_s_cable_is_out_is_marked_good() {
    let _machines = qemu::declared(Machines::of(1, memory_on_trial(), Display::OF_A_MACHINE));
    // The archreview-r78 addendum (the coordinator's ruling Q1 (a)): the
    // boot's check of a version's own networks fails nothing for the
    // world's faults. The saved machine on trial (`+3`), versions pushed
    // from `uplink` as well as `lan`, `uplink`'s cable pulled before its
    // first instruction. The fault injected: no link on a network the
    // check asks about. What is observed: the console (the boot marked
    // good, no unit failed), and the check's own word, read back as root:
    // `uplink` said without a link, no fault, `lan` brought up. A check
    // that took a card without a link for a fault fails it.
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = pushed_from_its_uplink(&at, |fixture| fixture, UPLINK_RANGED);
    let version = built_on_trial(&at, &configuration, (false, true));
    let installed = crate::acceptance::slots::days_before(&version, 2);
    let root = at.join("keys/ssh-root");
    let (machine, port) = started_offline(&at, 0, (true, false));
    let said = plain(&machine.waiting_for(
        &format!("{MARKED_GOOD}, or {NOT_COMPLETE}"),
        Timeout::Boot.duration(),
        |said| assessed(said),
    ));
    marked_good_without_waiting_for_the_clock(
        &said,
        (&machine, port, &root),
        ("the start with its update network's cable out", &installed),
    );
    let checked = the_networks_check_s(port, &root);
    assert!(
        checked.contains("[update-network-unreached] uplink's card has no link"),
        "the check did not say uplink has no link:\n{checked}"
    );
    assert!(
        checked.contains("[update-network-up] NetworkManager brought up lan's profile on its card"),
        "the check did not say lan was brought up:\n{checked}"
    );
    assert!(
        !checked.contains("the boot's check fails"),
        "the check failed on a cable out:\n{checked}"
    );
}

/// The saved machine's project's site's zone, as its fixture declares it,
/// and with the country a WLAN card's rules are of, which the breaker of
/// the check of a version's own networks declares.
const LAB_S_ZONE: &str = "    timezone: UTC\n";
const LAB_S_ZONE_AND_COUNTRY: &str = "    timezone: UTC\n    country: DE\n";

/// The vault entry the breaker's WLAN names for its passphrase.
const UPLINK_PASSPHRASE: &str = "uplink-wifi";

/// Verifies: REQ-UPDATE-247. Technique: fault-injection. Oracle: observation.
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_version_on_trial_whose_update_network_s_profile_is_none_for_its_card_falls_back() {
    let _machines = qemu::declared(Machines::of(1, memory_on_trial(), Display::OF_A_MACHINE));
    // The archreview-r78 addendum's breaker (the coordinator's ruling Q1
    // (a)): a version whose network configuration is broken, with the card
    // there and its link up, falls back. The saved machine on trial (`+3`),
    // versions pushed from `uplink` too, and `uplink` declared a WLAN --
    // `wifi:` in its project, `wifi` among its hardware -- on the wired card
    // its file binds it to: a profile the build writes and NetworkManager
    // loads, and never brings up on that card, as it is none for it. Its
    // wire held by a peer that answers nothing, so that the card has its
    // link. No configuration the build takes makes NetworkManager fail a
    // wired card for one of its configuration's reasons (each is held by
    // `atomos-update`'s tests on a bus of their own); a profile that is
    // none for its card is the configuration's fault the device shows. What
    // is observed: the console -- the check's verdict, its unit failed, the
    // updater's fallback starting the machine again, a try counted off, and
    // the version never marked good. Without the check the version is
    // marked good: the cable-out test is the same machine but for the WLAN.
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = pushed_from_its_uplink(
        &at,
        |fixture| {
            assert!(!fixture.contains("\nhardware:"), "{fixture}");
            format!("{}\nhardware: [wifi]\n", fixture.trim_end())
        },
        UPLINK_A_WLAN,
    );
    // A radio obeys its country's rules: the site says which.
    let project = at.join(atomos_config::project::FILE);
    let written = std::fs::read_to_string(&project).expect("the project");
    assert!(written.contains(LAB_S_ZONE), "{written}");
    std::fs::write(
        &project,
        written.replacen(LAB_S_ZONE, LAB_S_ZONE_AND_COUNTRY, 1),
    )
    .expect("the project");
    built_on_trial_with_a_passphrase(&at, &configuration);
    let (machine, _port, _peer) = started_unanswered(&at, 0, false);
    let said = plain(&machine.waiting_for(
        &format!("{STARTED_AGAIN:?}, then a restart, or {MARKED_GOOD}"),
        Timeout::Scenario.duration(),
        |said| {
            let said = plain(said);
            said.contains(MARKED_GOOD)
                || (said.contains(STARTED_AGAIN)
                    && crate::acceptance::slots::after_the_last(&said, STARTED_AGAIN)
                        .contains("reboot: Restarting system"))
        },
    ));
    for line in said
        .lines()
        .filter(|line| line.contains("atomos-update") || line.contains("NetworkManager"))
    {
        eprintln!("serial: {}", line.trim_end());
    }
    let idle = "[update-network-faulted] NetworkManager has not brought up uplink's profile on \
                its card, which has its link";
    assert!(
        said.contains(idle),
        "the check did not say {idle:?}:\n{}",
        tail(&said)
    );
    let failing = atomos_update::networks::failing(&["uplink"]);
    assert!(
        said.contains(&failing),
        "the check did not fail:\n{}",
        tail(&said)
    );
    assert!(
        said.contains(&format!("Failed to start {THE_NETWORKS_CHECK}"))
            || said.contains(&format!("{THE_NETWORKS_CHECK}: Failed with result")),
        "its unit did not fail:\n{}",
        tail(&said)
    );
    assert!(
        said.contains(STARTED_AGAIN) && !said.contains(MARKED_GOOD),
        "the version on trial was not started again at once, a try counted off, or was marked \
         good:\n{}",
        tail(&said)
    );
}

/// [`built_on_trial`]'s machine, not a desktop and with no version before
/// beside it, its project's vault holding [`UPLINK_PASSPHRASE`] before it
/// is built: the passphrase of the WLAN its breaker declares.
fn built_on_trial_with_a_passphrase(at: &Path, configuration: &Path) {
    admitted(at.as_os_str());
    crate::acceptance::vaulted::atomos_stored(
        (configuration.as_os_str(), UPLINK_PASSPHRASE),
        "the hotel's passphrase",
    );
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let record = std::fs::read_to_string(at.join("image.manifest.json")).expect("the record");
    let version =
        atomos_engine::manifest::version(&record).expect("a record that names its version");
    crate::acceptance::slots::counted(&started_from(at), &version, &[(version.as_str(), "+3")]);
}
