// SPDX-License-Identifier: Apache-2.0

//! A system service's `AppArmor` profile enforced (roadmap M4.9; decision
//! 0323 as amended 2026-12-29; the coordinator's ruling of 2026-12-29 on
//! block apparmorenforced): the image carries the profile, `AppArmor`'s
//! parser and the ABI the profile names, and a loader of its own runs the
//! parser on the profile before the service, which names it by
//! `AppArmorProfile=` without `-` -- systemd refuses to start the service
//! where the profile is not loaded, rather than starting it unconfined. On
//! a pooled machine, the ARC's sizing unit: started under its profile in
//! enforce mode, nothing refused, and each claim of the way broken and
//! mended on the daemon's line; a profile that does not compile fails its
//! loader, and the service is never started; and a version on trial whose
//! profile refuses its own service, or does not load, falls back to the
//! version before. On a member of a cluster, a pod that asks for
//! `RuntimeDefault` runs under k3s's containerd's profile, and the kernel
//! holds no profile but that and the image's enforced one (the review's
//! decision 1, 2026-12-30; measurement 0400). And the observer of overlaps,
//! a named exception of D-20261230-1133, measured in a pair of starts of
//! the linked example's Berlin gateway, enforced and not.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use atomos_config::requirements::K3S;
use atomos_program_manifest::facts::{PARSER, POLICY_PROFILES, PROFILES};
use atomos_qemu::machine::Display;
use atomos_test_image::fitting::Laid;
use atomos_testkit::qemu::{
    self, Machines, asked, booted_from, card, credential, described, enclosing, plain, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{
    PLANE, THE_FLAGSHIP_ATTACKS, atomos_test_told, image_at_most, prober,
};
use crate::acceptance::booted::tail;
use crate::acceptance::building::{PinnedDownload, pinned_in_its_project};
use crate::acceptance::pod_image;
use crate::acceptance::pooled::{
    ORDINARY, as_root, booted_on_its_pool, pooled_built_laying, pooled_started_as,
};
use crate::acceptance::projects::{RESOLVING_MEMBER, with_its_vault};
use crate::acceptance::slots::{
    Braking, Laying, Started, after_the_last, until_said, updated_braked,
};
use crate::acceptance::slotted::KEEPING;
use crate::acceptance::vaulted::PASSPHRASE;
use crate::acceptance::vm::root_logs_in;

/// The unit whose profile is enforced: the ARC's sizing, on every machine
/// with a pool.
const UNIT: &str = atomos_config::schema::storage::ARC_UNIT;

/// The profile of [`UNIT`], named as the unit is.
fn profile() -> &'static str {
    UNIT.trim_end_matches(".service")
}

/// The unit that loads it.
fn loader() -> String {
    atomos_config::expectations::profile_loader_unit(UNIT)
}

/// The status systemd gives a unit's process that ends before its program
/// because its profile could not be changed to (`EXIT_APPARMOR_PROFILE`,
/// systemd's `exec_invoke`): `status=231/APPARMOR`.
const EXIT_APPARMOR_PROFILE: &str = "231";

/// Why the machine whose unit is started without its profile is judged at
/// its end by its journal: the kernel's record of that refusal comes as
/// systemd's line of the start is half written on the console, and
/// continues it, never a line the judge can take for the kernel's.
const BY_THE_JOURNAL: &str = "a start refused for want of its profile, whose kernel record \
                              the console shows inside systemd's line of that start";

/// Why the machine whose version on trial refuses its own service is
/// judged by its journal: the kernel's records of the refusals it provokes
/// come as systemd's lines of that service's start are half written on the
/// console, never a line the judge can take for the kernel's, and the
/// journal keeps each on a line of its own over every boot.
const PROVOKED_BY_THE_JOURNAL: &str = "a service refused by its own profile, whose kernel records \
                                       the console shows inside systemd's lines of its starts";

/// The claims of the way, each asked of the machine and broken on the
/// daemon's line.
fn claims() -> [String; 3] {
    [
        format!("hardening:apparmor/enforced/{}", profile()),
        format!("hardening:apparmor/loaded_before/{UNIT}"),
        atomos_config::expectations::PARSER_RUN_BY_LOADERS_ALONE.to_owned(),
    ]
}

/// Verifies: STD-SEC-38, STD-SEC-77, M4.9. Technique: scenario. Oracle:
/// the kernel's policy and systemd's word.
///
/// A pooled machine: every claim it makes about itself held, the way's
/// among them; its profile listed by the kernel in enforce mode, its unit
/// started under it, after its loader, which ran the parser once; the
/// parser root's, and named by no unit but the loader; no refusal of
/// `AppArmor`'s in the boot's journal. Each claim of the way broken on the
/// daemon's line -- the profile taken away and the unit stopped, the
/// daemon naming the profile, and a start of the unit then refused by
/// systemd (`status=231/APPARMOR`); the order taken away; a unit that runs
/// the parser -- failing while broken, and holding again once mended. What
/// the loader took is said.
#[test]
fn a_pooled_machine_s_service_runs_under_its_profile_enforced_and_its_claims_break_by_name() {
    let _machines = qemu::declared(the_pooled_machine());
    let at = workspace();
    let (mut machine, port, root, said) = booted_on_its_pool(&at);
    machine.judged_by_its_journal(BY_THE_JOURNAL);
    for claim in claims() {
        assert!(
            said.contains(&format!("TESTD ok {claim} ")),
            "{claim} was not held at the start:\n{}",
            tail(&said)
        );
    }
    held_under_its_profile(port, &root);

    let patience = Timeout::Answer.duration();
    for claim in claims() {
        let broke = machine.broke(&claim, patience);
        assert_eq!(broke.trim_end(), format!("TESTD broke {claim}"));
        let asked = machine.asked_once(&claim, patience);
        assert!(
            asked.starts_with(&format!("TESTD failed {claim} [")),
            "it did not fail while broken:\n{asked}"
        );
        if claim.starts_with("hardening:apparmor/enforced/") {
            // Taken away, the profile is named by the daemon's answer, and
            // systemd refuses to start the unit without it: never
            // unconfined. The kernel records that refusal of the start --
            // of the unconfined manager's change to a profile it does not
            // know -- only at times: excused, never wanted.
            assert!(asked.contains(profile()), "{asked}");
            machine.excusing(atomos_test_world::refusal::Provoked::of(
                "unconfined",
                "change_onexec",
                profile(),
            ));
            let started = as_root(
                port,
                &root,
                &format!("! systemctl start {UNIT} && ! systemctl is-active --quiet {UNIT}"),
            );
            // As the manager holds it, not its journal, which reads the
            // line of the exit only once journald has taken it.
            let refused = properties_of((port, &root), UNIT, &["Result", "ExecMainStatus"]);
            assert_eq!(
                (
                    refused["Result"].as_str(),
                    refused["ExecMainStatus"].as_str()
                ),
                ("exit-code", EXIT_APPARMOR_PROFILE),
                "systemd did not refuse the unit for its profile: {refused:?}\n{started}"
            );
        }
        let mended = machine.mended(&claim, patience);
        assert_eq!(mended.trim_end(), format!("TESTD mended {claim}"));
        let asked = machine.asked_once(&claim, patience);
        assert!(
            asked.starts_with(&format!("TESTD ok {claim} [")),
            "it did not hold once mended:\n{asked}"
        );
    }
    let after = as_root(
        port,
        &root,
        &format!(
            "grep -F '{} (' {POLICY_PROFILES}; \
             systemctl show --property=ActiveState {UNIT}",
            profile()
        ),
    );
    assert_eq!(
        after.lines().collect::<Vec<_>>(),
        [
            format!("{} (enforce)", profile()).as_str(),
            "ActiveState=active"
        ],
        "not as it was once mended:\n{after}"
    );
    drop(machine);
}

/// What the pooled machine reached through `port` as root by `root`'s key
/// shows of its enforced unit at its start: the profile listed by the
/// kernel in enforce mode, the unit started under it, its loader run once
/// and what it took said, the parser root's, and no refusal of
/// `AppArmor`'s in the boot's journal.
fn held_under_its_profile(port: u16, root: &std::path::Path) {
    let loader = loader();
    let listed = as_root(
        port,
        root,
        &format!("grep -F '{} (' {POLICY_PROFILES}", profile()),
    );
    assert_eq!(
        listed.trim_end(),
        format!("{} (enforce)", profile()),
        "the profile is not enforced"
    );
    let unit = properties_of(
        (port, root),
        UNIT,
        &["ActiveState", "Result", "AppArmorProfile"],
    );
    assert_eq!(
        (
            unit["ActiveState"].as_str(),
            unit["Result"].as_str(),
            unit["AppArmorProfile"].as_str()
        ),
        ("active", "success", profile()),
        "{UNIT} did not run under its profile: {unit:?}"
    );
    let ran = properties_of(
        (port, root),
        &loader,
        &[
            "ActiveState",
            "Result",
            "ExecMainStartTimestampMonotonic",
            "ExecMainExitTimestampMonotonic",
        ],
    );
    assert_eq!(
        (ran["ActiveState"].as_str(), ran["Result"].as_str()),
        ("active", "success"),
        "{loader} did not load it: {ran:?}"
    );
    let at_monotonic = |key: &str| {
        ran[key]
            .parse::<u64>()
            .unwrap_or_else(|why| panic!("{key}: {why}: {ran:?}"))
    };
    eprintln!(
        "the loader ran {} us",
        at_monotonic("ExecMainExitTimestampMonotonic")
            .saturating_sub(at_monotonic("ExecMainStartTimestampMonotonic")),
    );
    let parser = as_root(port, root, &format!("stat -c '%U %G %a' {PARSER}"));
    assert_eq!(
        parser.trim_end(),
        "root root 755",
        "the parser is not root's"
    );
    let denied = as_root(
        port,
        root,
        "journalctl --boot --no-pager --output=cat | grep -F 'apparmor=\"DENIED\"' || true",
    );
    assert!(
        denied.trim().is_empty(),
        "AppArmor refused something in the boot:\n{denied}"
    );
}

/// What systemd shows of `unit`'s `properties` on the machine reached
/// through `port` as root by `root`'s key, by name: `systemctl show` says
/// them in an order of its own.
fn properties_of(
    (port, root): (u16, &std::path::Path),
    unit: &str,
    properties: &[&str],
) -> std::collections::BTreeMap<String, String> {
    let asked = properties.join(" --property=");
    let said = as_root(
        port,
        root,
        &format!("systemctl show --property={asked} {unit}"),
    );
    let shown: std::collections::BTreeMap<String, String> = said
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    for property in properties {
        assert!(
            shown.contains_key(*property),
            "{unit}: no {property}:\n{said}"
        );
    }
    shown
}

/// The profile of [`UNIT`] spoiled so that the parser refuses it: a rule
/// no grammar of `AppArmor`'s has.
fn uncompiled() -> Vec<u8> {
    format!(
        "abi <abi/4.0>,\n\nprofile \"{}\" {{\n  this is no rule,\n}}\n",
        profile()
    )
    .into_bytes()
}

/// The pooled machine, as its tests here start it, declared: one at a
/// time, on the floor of its image (`on_what_it_needs`).
fn the_pooled_machine() -> Machines {
    Machines::of(
        1,
        ORDINARY.memory.max(image_at_most()),
        Display::OF_A_MACHINE,
    )
}

/// Verifies: STD-SEC-77, M4.9. Technique: fault-injection. Oracle:
/// systemd's word and the parser's.
///
/// The pooled machine with its profile spoiled, so that the parser refuses
/// it: its loader fails, naming the profile's file, and the unit it
/// confines is never started -- not unconfined, not at all -- its claim
/// failing, naming the profile.
#[test]
fn a_profile_that_does_not_compile_fails_its_loader_and_its_service_never_starts() {
    let _machines = qemu::declared(the_pooled_machine());
    let at = workspace();
    let spoiled =
        [Laid::file(&format!("{PROFILES}/{}", profile()), 0o644, uncompiled()).expect("a place")];
    let own = pooled_built_laying(&at, &spoiled);
    let (machine, port) = pooled_started_as(&at, &at, &own, (None, &[]));
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    let enforced = format!("hardening:apparmor/enforced/{}", profile());
    assert!(
        said.contains(&format!("TESTD failed {enforced} [")),
        "{enforced} did not fail:\n{}",
        tail(&said)
    );
    let loader = loader();
    let ran = properties_of((port, &root), &loader, &["ActiveState", "Result"]);
    assert_eq!(
        (ran["ActiveState"].as_str(), ran["Result"].as_str()),
        ("failed", "exit-code"),
        "the loader did not fail: {ran:?}"
    );
    let unit = properties_of(
        (port, &root),
        UNIT,
        &["ActiveState", "ExecMainStartTimestampMonotonic"],
    );
    assert_eq!(
        (
            unit["ActiveState"].as_str(),
            unit["ExecMainStartTimestampMonotonic"].as_str()
        ),
        ("inactive", "0"),
        "{UNIT} was started: {unit:?}"
    );
    let journal = as_root(
        port,
        &root,
        &format!("journalctl --boot --no-pager --output=cat --unit={loader}"),
    );
    eprintln!("{loader}:\n{journal}");
    assert!(
        journal.contains(&format!("{PROFILES}/{}", profile())),
        "the parser did not name the profile:\n{journal}"
    );
    drop(machine);
}

/// The profile of [`UNIT`] as a version whose trace lacks the row of what
/// the service reads would carry it: its program and its libraries, and
/// not the share it is to hold the ARC to.
fn lacking_its_read() -> Vec<u8> {
    format!(
        "abi <abi/4.0>,\n\n\
         profile \"{}\" {{\n\
         \x20 /etc/ld.so.cache r,\n\
         \x20 /usr/lib/x86_64-linux-gnu/** mr,\n\
         \x20 /dev/null rw,\n\
         \x20 network unix stream,\n\
         \x20 /usr/lib/atomos/atomos-pools mr,\n\
         }}\n",
        profile()
    )
    .into_bytes()
}

/// The line the updater says as a version on trial whose boot did not
/// complete starts the machine again.
const STARTED_AGAIN: &str = "[trial-fall-back] the version that runs is on trial, and its boot \
                             did not complete: the machine starts again, a try counted off";

/// Verifies: STD-SEC-77, M4.9, decisions 0061 and 0098. Technique:
/// fault-injection. Oracle: the console and the publication's word.
///
/// A pooled machine pushed a version whose profile refuses its own service
/// -- the share it reads -- loaded and enforced: the service fails in each
/// of the version's three tries, its boot never completes, and the machine
/// falls back to the version before, which comes up; the publication says
/// it fell back.
#[test]
fn a_version_on_trial_whose_profile_refuses_its_own_service_falls_back() {
    let (said, _) = fallen_back(lacking_its_read(), true);
    assert!(
        said.contains(&format!("Failed to start {UNIT}")),
        "its service did not fail:\n{}",
        tail(&said)
    );
    // Refused by its profile: the share it reads.
    assert!(
        said.lines().any(|line| line.contains("apparmor=\"DENIED\"")
            && line.contains(&format!("profile=\"{}\"", profile()))
            && line.contains("name=\"/etc/atomos/zfs-arc-share\"")),
        "its profile did not refuse it the share:\n{}",
        tail(&said)
    );
}

/// Verifies: STD-SEC-77, M4.9, decisions 0061, 0098 and 0323 (ii).
/// Technique: fault-injection. Oracle: the console and the publication's
/// word.
///
/// A pooled machine pushed a version whose profile of its enforced unit
/// does not compile: on each of the version's three tries the profile's
/// loader fails and the unit is never started -- the unit left by its
/// failed requirement, not failed itself -- and the boot never completes,
/// as the failed loader is a failed unit; the machine falls back to the
/// version before, which comes up with its profile enforced, reached again
/// on its network by the publisher, whose publication says it fell back.
#[test]
fn a_version_on_trial_whose_profile_does_not_load_falls_back() {
    let (_, tried) = fallen_back(uncompiled(), false);
    let loader = loader();
    assert!(
        tried.contains(&format!("Failed to start {loader}")),
        "its profile's loader did not fail:\n{}",
        tail(&tried)
    );
    assert!(
        !tried.contains(&format!("Starting {UNIT}")),
        "{UNIT} was started without its profile:\n{}",
        tail(&tried)
    );
}

/// A version pushed onto a pooled machine with `laid` as its enforced
/// unit's profile, started and waited for until it fell back: on trial
/// three times, then the version before up with its profile enforced and
/// its daemon's summary said, and the publication -- the publisher reaching
/// the machine again on its network -- saying it fell back; what its
/// console said, and what it said from the pushed version's first start to
/// its last try's end. Where the profile `refuses` its service, its
/// refusals are what the test provokes and wants.
fn fallen_back(laid: Vec<u8>, refuses: bool) -> (String, String) {
    // The version before runs its project's plane: its pooled version's
    // memory raised to the plane's floor its image carries
    // (`on_what_it_needs`).
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(PLANE),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let spoiled = [Laid::file(&format!("{PROFILES}/{}", profile()), 0o644, laid).expect("a place")];
    let update = updated_braked(
        &at,
        (&KEEPING, Laying::ByTheInstaller),
        &Braking {
            laid: &spoiled,
            ..Braking::default()
        },
    );
    let Started { mut machine, port } = update.started(&at);
    if refuses {
        machine.provoking(profile());
        machine.judged_by_its_journal(PROVOKED_BY_THE_JOURNAL);
    }
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publishing = update.publishing(port);
    let before = format!("atomos-init: the version is {}", update.before);
    let after = format!("atomos-init: the version is {}", update.after);
    let said = plain(&machine.waiting_for(
        &format!("{STARTED_AGAIN:?} three times, then {before:?} and its summary"),
        Timeout::Scenario.duration() * 3,
        |said| {
            let said = plain(said);
            said.matches(STARTED_AGAIN).count() >= 3
                && after_the_last(&said, STARTED_AGAIN).contains(&before)
                && after_the_last(&said, &before).contains("TESTD summary")
        },
    ));
    for line in said.lines().filter(|line| {
        line.contains(UNIT) || line.contains("trial-fall-back") || line.contains("atomos-init:")
    }) {
        eprintln!("serial: {}", line.trim_end());
    }
    assert_eq!(
        said.matches(&after).count(),
        3,
        "the version pushed was not tried three times:\n{}",
        tail(&said)
    );
    let came_up = after_the_last(&said, &before);
    assert!(
        came_up.contains(&format!(
            "TESTD ok hardening:apparmor/enforced/{} ",
            profile()
        )),
        "the version before did not come up with its profile:\n{}",
        tail(came_up)
    );
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains(&format!("fell back to {}", update.before)),
        "{publication}"
    );
    drop(machine);
    let tried = said
        .find(&after)
        .zip(said.rfind(STARTED_AGAIN))
        .and_then(|(first, last)| said.get(first..last))
        .unwrap_or_default()
        .to_owned();
    (said, tried)
}

/// How many boots of each way the measurement takes, in turn.
const PAIRS: usize = 3;

/// What the measurement lays for a boot with nothing enforced: the loader
/// running nothing, and the unit naming no profile -- the same units, the
/// same order, the parser's work alone taken out.
fn unenforced() -> Vec<Laid> {
    vec![
        Laid::file(
            &format!("/etc/systemd/system/{}.d/50-atomos-measured.conf", loader()),
            0o644,
            b"[Service]\nExecStart=\nExecStart=/bin/true\n".to_vec(),
        )
        .expect("a place"),
        Laid::file(
            &format!("/etc/systemd/system/{UNIT}.d/50-atomos-measured.conf"),
            0o644,
            b"[Service]\nAppArmorProfile=\n".to_vec(),
        )
        .expect("a place"),
    ]
}

/// Measures: what loading the enforced profile costs the boot (the
/// coordinator's ruling of 2026-12-29, its fourth condition: with its
/// profile it must not be on the critical path measurably). Technique:
/// paired boots of one build, in turn as built and with the loader's work
/// taken out ([`unenforced`]). Printed as `MEASURED enforced`: the way, the
/// loader's run, when the unit, the local file systems and the machine's
/// start were reached, in microseconds of the boot.
#[test]
#[ignore = "a measurement: run it with --ignored when what the enforced profiles' loading costs a boot is asked again (roadmap M4.9)"]
fn what_loading_an_enforced_profile_costs_the_boot_is_measured_in_pairs() {
    // Each boot let go of before the next.
    let _machines = qemu::declared(the_pooled_machine());
    let at = workspace();
    let own = crate::acceptance::pooled::pooled_built(&at);
    let configuration = at.join("pooled.atomos.yaml");
    let unenforced = unenforced();
    let loader = loader();
    for pair in 0..PAIRS {
        for (way, laid) in [("enforced", &[][..]), ("unenforced", &unenforced[..])] {
            crate::acceptance::building::laying(&at, &configuration, laid);
            let (mut machine, port) = pooled_started_as(&at, &at, &own, (None, &[]));
            let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
            // Enforced where it is meant to be: the boots compared differ
            // in the parser's work.
            let enforced = format!("TESTD ok hardening:apparmor/enforced/{} ", profile());
            assert_eq!(
                said.contains(&enforced),
                way == "enforced",
                "{way}:\n{}",
                tail(&said)
            );
            let root = at.join("keys/ssh-root");
            root_logs_in(&machine, port, &root);
            let ran = properties_of(
                (port, &root),
                &loader,
                &[
                    "ExecMainStartTimestampMonotonic",
                    "ExecMainExitTimestampMonotonic",
                ],
            );
            let reached = |unit: &str| {
                properties_of(
                    (port, &root),
                    unit,
                    &["ActiveEnterTimestampMonotonic"],
                )["ActiveEnterTimestampMonotonic"]
                    .clone()
            };
            eprintln!(
                "MEASURED enforced {way} {pair} loader {} {} unit {} local-fs {} multi-user {}",
                ran["ExecMainStartTimestampMonotonic"],
                ran["ExecMainExitTimestampMonotonic"],
                reached(UNIT),
                reached("local-fs.target"),
                reached("multi-user.target"),
            );
            machine
                .power_off(Timeout::Boot.duration())
                .unwrap_or_else(|why| panic!("{why}"));
        }
    }
}

/// The observer of overlaps, which runs where a leased way out sits beside
/// a tunnel that carries prefixes: the first unit to join the enforced list
/// beside the loader's own, a named exception of D-20261230-1133.
const OVERLAP: &str = atomos_config::schema::networks::OVERLAP_UNIT;

/// The linked example's Berlin gateway, as the paired boots start it: its
/// way out leased, both links ending on it, so that the observer runs; and
/// root let in over SSH from its network, by the key its build makes.
const BERLIN: &str = "gw-berlin.atomos.yaml";

/// Root over SSH on Berlin's network, added to the gateway for the paired
/// boots alone: how the test reads systemd's moments of the start.
const BERLIN_ROOT_OVER_SSH: &str =
    "\nssh:\n  reachable_from: [lan-ber]\n  users:\n    - user: root\n      keys: [generate]\n";

/// Where Berlin's gateway stands on its network, which it provides: the
/// first address of the range its project gives `lan-ber`.
fn on_lan_ber() -> atomos_qemu::machine::StaticAddress {
    atomos_qemu::machine::StaticAddress::new(std::net::Ipv4Addr::new(192, 168, 38, 1), 24)
        .expect("an address QEMU's network can stand beside")
}

/// The linked project copied into `at` with its vault, Berlin's gateway
/// given root over SSH -- acknowledged -- and built for a test: the
/// project's directory, and the gateway's own passphrase.
fn berlin_built(at: &std::path::Path) -> (std::path::PathBuf, String) {
    let project = with_its_vault(
        crate::acceptance::projects::LINKED,
        &[
            atomos_config::project::FILE,
            BERLIN,
            "gw-hamburg.atomos.yaml",
            "gw-munich.atomos.yaml",
        ],
        &at.join("linked"),
    );
    let configuration = project.join(BERLIN);
    let fixture = std::fs::read_to_string(&configuration).expect("the fixture");
    std::fs::write(&configuration, format!("{fixture}{BERLIN_ROOT_OVER_SSH}"))
        .expect("the gateway, given root over SSH");
    crate::common::administrator::acknowledging(
        &project,
        BERLIN,
        &[crate::common::administrator::Acknowledged {
            warning: "root-over-ssh",
            because: "the test reads systemd's moments of the start as root, by the key its build made",
        }],
    );
    crate::acceptance::building::signing_keys(&project.join("keys"));
    crate::acceptance::building::built_answering(
        &project,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = crate::acceptance::kept::vault_secret(&project, "machines/gw-berlin/passphrase");
    (project, own)
}

/// Berlin's gateway built in `project` started from its disk, with what
/// QEMU keeps of this start in `workspace`: on its own network, where its
/// SSH is forwarded, and on QEMU's own as its way out, whose DHCP leases it
/// an address. The machine and the port its SSH is reached at.
fn berlin_started(
    project: &std::path::Path,
    workspace: &std::path::Path,
    own: &str,
) -> (atomos_testkit::qemu::Machine, u16) {
    let vault = crate::acceptance::kept::machine_vault(project, "gw-berlin");
    std::fs::create_dir_all(workspace).expect("a directory for the start");
    crate::acceptance::kept::with_ssh_forwarded_to(Some(on_lan_ber()), |network| {
        atomos_testkit::qemu::Machine::start(
            &crate::acceptance::building::enrolled_firmware(&project.join("keys"), project),
            workspace,
            &crate::acceptance::building::on_what_it_needs(
                project,
                atomos_qemu::machine::Machine {
                    disks: vec![booted_from(&crate::acceptance::building::started_from(
                        project,
                    ))],
                    cards: vec![
                        card("52:54:00:00:38:01", Some(0x10), network),
                        card(
                            "52:54:00:00:38:02",
                            Some(0x11),
                            atomos_qemu::machine::Network::User {
                                forwards: vec![],
                                address: None,
                            },
                        ),
                    ],
                    // Beside its passphrase, the image's key the stand-in for
                    // atomos Setup installs its vault with at the first start
                    // (D-20261224-0120).
                    credentials: vec![
                        credential("atomos.vault", own),
                        crate::acceptance::building::setup_credential(project, &vault, own),
                    ],
                    ports: vec![asked(workspace)],
                    directory: enclosing(&[project, workspace]),
                    ..described(workspace)
                },
            ),
        )
    })
}

/// What the paired boots lay for the boot with the observer unenforced:
/// its loader running nothing, and the unit naming no profile -- as
/// [`unenforced`] lays them for the ARC's sizing unit.
fn overlap_unenforced() -> Vec<Laid> {
    let loader = atomos_config::expectations::profile_loader_unit(OVERLAP);
    vec![
        Laid::file(
            &format!("/etc/systemd/system/{loader}.d/50-atomos-measured.conf"),
            0o644,
            b"[Service]\nExecStart=\nExecStart=/bin/true\n".to_vec(),
        )
        .expect("a place"),
        Laid::file(
            &format!("/etc/systemd/system/{OVERLAP}.d/50-atomos-measured.conf"),
            0o644,
            b"[Service]\nAppArmorProfile=\n".to_vec(),
        )
        .expect("a place"),
    ]
}

/// Measures: what loading the observer of overlaps' enforced profile costs
/// the start of the machine it runs on (D-20261230-1133 as amended
/// 2026-12-30 18:50: its paired-boot run; measurement 0576). Technique: one build of the
/// linked example's Berlin gateway, started once as built and once with
/// the profile's loading taken out ([`overlap_unenforced`]). Enforced, the
/// observer's claims hold -- its profile enforced, loaded before it, the
/// unit running -- and nothing is refused; unenforced, its profile is not
/// enforced and the unit runs all the same. Printed as `MEASURED overlap`:
/// the way, the loader's run, when the unit, the local file systems and
/// the machine's start were reached, in microseconds of the boot.
#[test]
#[ignore = "a measurement: run it with --ignored when the observer of overlaps' enforced profile is asked to show what it costs a start (D-20261230-1133)"]
fn what_the_observer_of_overlaps_profile_costs_the_start_is_measured_in_a_pair() {
    let at = workspace();
    let (project, own) = berlin_built(&at);
    // One start at a time, each on what the gateway's image needs.
    let _machines = qemu::declared(Machines::like(
        1,
        &crate::acceptance::building::on_what_it_needs(&project, described(&at)),
    ));
    let configuration = project.join(BERLIN);
    let unenforced = overlap_unenforced();
    let loader = atomos_config::expectations::profile_loader_unit(OVERLAP);
    let profile = OVERLAP.trim_end_matches(".service");
    let claims = [
        format!("hardening:apparmor/enforced/{profile}"),
        format!("hardening:apparmor/loaded_before/{OVERLAP}"),
        format!("hardening:running/{OVERLAP}"),
    ];
    for (way, laid) in [("enforced", &[][..]), ("unenforced", &unenforced[..])] {
        crate::acceptance::building::laying(&project, &configuration, laid);
        let (mut machine, port) = berlin_started(&project, &at.join(way), &own);
        let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
        // Enforced, every claim of the observer's holds; unenforced, its
        // profile is not, and the unit runs all the same.
        let held = |claim: &str| said.contains(&format!("TESTD ok {claim} "));
        if way == "enforced" {
            for claim in &claims {
                assert!(held(claim), "{claim} did not hold:\n{}", tail(&said));
            }
        } else {
            assert!(!held(&claims[0]), "{way}: {}:\n{}", claims[0], tail(&said));
            assert!(held(&claims[2]), "{way}: {}:\n{}", claims[2], tail(&said));
        }
        let root = project.join("keys/ssh-root");
        root_logs_in(&machine, port, &root);
        let unit = properties_of(
            (port, &root),
            OVERLAP,
            &[
                "ActiveState",
                "AppArmorProfile",
                "ActiveEnterTimestampMonotonic",
            ],
        );
        assert_eq!(
            (
                unit["ActiveState"].as_str(),
                unit["AppArmorProfile"].as_str()
            ),
            ("active", if way == "enforced" { profile } else { "" }),
            "{way}: {OVERLAP}: {unit:?}"
        );
        if way == "enforced" {
            let denied = as_root(
                port,
                &root,
                "journalctl --boot --no-pager --output=cat | grep -F 'apparmor=\"DENIED\"' || true",
            );
            assert!(
                denied.trim().is_empty(),
                "AppArmor refused something in the boot:\n{denied}"
            );
        }
        let ran = properties_of(
            (port, &root),
            &loader,
            &[
                "ExecMainStartTimestampMonotonic",
                "ExecMainExitTimestampMonotonic",
            ],
        );
        let reached = |unit: &str| {
            properties_of((port, &root), unit, &["ActiveEnterTimestampMonotonic"])
                ["ActiveEnterTimestampMonotonic"]
                .clone()
        };
        eprintln!(
            "MEASURED overlap {way} loader {} {} unit {} local-fs {} multi-user {}",
            ran["ExecMainStartTimestampMonotonic"],
            ran["ExecMainExitTimestampMonotonic"],
            unit["ActiveEnterTimestampMonotonic"],
            reached("local-fs.target"),
            reached("multi-user.target"),
        );
        machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("{why}"));
    }
}

/// The image the test builds of [`CONFINED`]'s program, the pod's and its
/// pause image.
const CONFINED_IMAGE: &str = "atomos.test/confined:1";

/// The program a member and its pod run, below the crate.
const CONFINED: &str = "tests/programs/confined.rs";

/// The test of the operator's own the member is given: [`CONFINED`]'s
/// program run as root with the image's archive, k3s's program, the
/// directory of its settings' drop-ins, the kernel's list of its profiles
/// and the profiles the image enforces.
fn confined_test() -> String {
    format!(
        "tests:\n  - name: pods-confined\n    command: [/run/confined, confined, {k3s}, \
         /run/confined.tar, {drop_ins}, {POLICY_PROFILES}, {enforced}]\n    timeout: 10min\n    \
         files:\n      - from: ./confined\n        to: /run/confined\n        mode: \"0755\"\n      \
         - from: ./confined.tar\n        to: /run/confined.tar\n        mode: \"0644\"\n",
        k3s = atomos_config::project::K3S_PROGRAM,
        drop_ins = atomos_config::project::K3S_SETTINGS_DROP_INS,
        enforced = profile(),
    )
}

/// Verifies: STD-SEC-38, M4.9, REQ-SEC-150. Technique: scenario. Oracle:
/// observation, measurement 0400.
///
/// A member of a site's cluster, every one pooled (a member without a pool
/// is refused), given an image the test builds and hands it -- one static
/// program, imported into k3s's containerd and its pause image too, so
/// that no registry is asked. A pod of it that asks for `RuntimeDefault`
/// starts, its process runs under containerd's profile in enforce mode, as
/// the kernel says it in the process's `/proc/<pid>/attr/current`, and the
/// kernel holds no profile but containerd's and the image's enforced one,
/// each enforcing: the parser, on the member for containerd as for the
/// enforced profile's loader, was run by those two alone; and every claim
/// holds, the parser's among them.
#[test]
fn a_member_s_pod_runs_under_containerd_s_profile_and_nothing_else_loads_one() {
    // A member of a cluster, which its build's record holds to k3s's share
    // beside the rest of the system: what `atomos test` gives an image and
    // that share, beside the prober.
    let _machines = qemu::declared(
        Machines::of(
            1,
            image_at_most().saturating_add(K3S.share(1) >> 20),
            Display::OF_A_MACHINE,
        )
        .and(prober()),
    );
    let at = workspace();
    let project = with_its_vault(
        RESOLVING_MEMBER,
        &["atomos.project.yaml", "node1.atomos.yaml"],
        &at.join("resolving-member"),
    );
    let program = pod_image::program(&project, CONFINED, "confined");
    pod_image::image(&program, CONFINED_IMAGE, &["hold"]);
    let node = project.join("node1.atomos.yaml");
    let written = std::fs::read_to_string(&node).expect("the member's file");
    std::fs::write(&node, format!("{written}\n{}", confined_test())).expect("the member's test");
    // k3s's binary pinned in the project's lock list as its module pins the
    // release (decision 0148), from the store every test shares.
    pinned_in_its_project(
        (&project, &at.join("cache")),
        &["node1"],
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
    // The world disturbed, the claims' breakers and the catalogue of
    // exhaustion attacks are the other tests' of a member and of the
    // enforced profile; here, the pod's confinement.
    let (said, passed) = atomos_test_told(
        &node,
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--leave-out",
            "breaking",
            "--leave-out",
            THE_FLAGSHIP_ATTACKS,
        ],
        &[PASSPHRASE],
    );
    // Everything it said, for whoever reads the run's log.
    eprintln!("{said}");
    assert!(passed, "the claims did not all hold:\n{said}");
    for claim in [
        "tests:pods-confined".to_owned(),
        atomos_config::expectations::PARSER_RUN_BY_LOADERS_ALONE.to_owned(),
        format!("hardening:apparmor/enforced/{}", profile()),
        "k3s:ready".to_owned(),
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
}
