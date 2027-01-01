// SPDX-License-Identifier: Apache-2.0

//! A system service's `AppArmor` profile enforced (roadmap M4.9; decision
//! 0323 as amended 2026-12-29; the coordinator's rulings of 2026-12-29 on
//! block apparmorenforced and of 2026-12-30 on simpler-r31 E2): the image
//! carries the profiles, `AppArmor`'s parser and the ABI the profiles name,
//! and one loader runs the parser once on every enforced profile before
//! their services, each of which names its own by `AppArmorProfile=`
//! without `-` -- systemd refuses to start a service where its profile is
//! not loaded, rather than starting it unconfined. On a pooled machine, the
//! ARC's sizing unit: started under its profile in enforce mode, nothing
//! refused, the parser run once for every enforced profile, and each claim
//! of the way broken and mended on the daemon's line; a profile that does
//! not compile fails the loader, its service refused and never run
//! unconfined, while the others it loaded start under theirs; a version on
//! trial whose profile refuses its own service, or does not load, falls
//! back to the version before; and what loading every enforced profile
//! costs the start, in paired boots of the pooled machine (measurement
//! 0558) and of it providing a network, the resolver's front of DNS over
//! TLS enforced beside the rest (measurement 0596). On a member
//! of a cluster, a pod that asks for `RuntimeDefault` runs under k3s's
//! containerd's profile, and the kernel holds no profile but that and the
//! image's enforced one (the review's decision 1, 2026-12-30; measurement
//! 0400). And the observer of overlaps, loaded by the one loader too,
//! measured in a pair of starts of the linked example's Berlin gateway,
//! enforced and not.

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
    ORDINARY, as_root, booted_on_its_pool, pooled_built, pooled_built_laying,
    pooled_built_laying_as, pooled_started_as,
};
use crate::acceptance::projects::{RESOLVING_MEMBER, with_its_vault};
use crate::acceptance::slots::{
    Braking, Laying, Started, after_the_last, until_said, updated_braked,
};
use crate::acceptance::slotted::KEEPING;
use crate::acceptance::vaulted::PASSPHRASE;
use crate::acceptance::vm::root_logs_in;
use crate::common::fixtures::{Form, PROVIDING};

/// The unit whose profile is enforced here: the ARC's, on every machine
/// with a pool, beside the host ID's.
const UNIT: &str = atomos_config::schema::storage::ARC_UNIT;

/// The profile of [`UNIT`], named as the unit is.
fn profile() -> &'static str {
    UNIT.trim_end_matches(".service")
}

/// The unit that loads it, and every other enforced profile.
fn loader() -> String {
    atomos_config::expectations::profiles_loader_unit()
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

/// Why the machine whose claims' mends restart the one loader is judged at
/// its end by its journal: the kernel's record of each profile the parser
/// loads comes as systemd's line of the loader's start is half written on
/// the console, and continues it, never a line the judge can take for the
/// kernel's.
const BY_THE_LOADER_S_RESTART: &str = "the one loader restarted by each claim's mend, whose \
                                       kernel records of the profiles it loads the console \
                                       shows inside systemd's line of that start";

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
        atomos_config::expectations::PARSER_RUN_BY_THE_LOADER_ALONE.to_owned(),
    ]
}

/// Verifies: STD-SEC-38, STD-SEC-77, M4.9. Technique: scenario. Oracle:
/// the kernel's policy and systemd's word.
///
/// A pooled machine: every claim it makes about itself held, the way's
/// among them; its profile listed by the kernel in enforce mode, its unit
/// started under it, after the one loader, which ran the parser once for
/// every enforced profile of the machine -- one process of the parser's the
/// kernel's records name for each of them; the parser root's, and named by
/// no unit but the loader; no refusal of `AppArmor`'s in the boot's
/// journal. Each claim of the way broken on the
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
    held_under_its_profile(port, &root, &enforced_in(&said));

    let patience = Timeout::Answer.duration();
    for claim in claims() {
        let broke = machine.broke(&claim, patience);
        // Each claim's breaker plans another answer
        // (expectations/hardening/enforced.rs).
        assert_eq!(
            broke.trim_end(),
            format!(
                "TESTD broke {claim} {}",
                atomos_test_world::answer::Outcome::Otherwise.word()
            )
        );
        let asked = machine.asked_once(&claim, patience);
        assert!(
            asked.starts_with(&format!("TESTD failed {claim} [")),
            "it did not fail while broken:\n{asked}"
        );
        if claim.starts_with("hardening:apparmor/enforced/") {
            // Taken away, the profile is named by the daemon's answer, and
            // systemd refuses to start the unit without it: never
            // unconfined. The kernel records that refusal of the start --
            // the unconfined manager's change to a profile it does not know
            // -- as the start asks it: excused, and wanted.
            assert!(asked.contains(profile()), "{asked}");
            machine.excusing(refused_for_want_of_its_profile());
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

/// What the pooled machine reached through `port` as root by `root`'s key,
/// whose enforced units are `enforced`, shows of [`UNIT`] at its start: the
/// profile listed by the kernel in enforce mode, the unit started under
/// it, the one loader run and what it took said, the kernel's records of
/// the parser's loads naming every enforced profile once and nothing else,
/// the parser root's, and no refusal of `AppArmor`'s in the boot's journal.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn held_under_its_profile(port: u16, root: &std::path::Path, enforced: &[String]) {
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
    // The one loader's run of the parser loaded every enforced profile of
    // the machine once, and nothing else: the kernel's records of the
    // parser's loads name each once.
    let loads = parser_loads((port, root));
    assert_eq!(
        loads.loads,
        profiles_of(enforced),
        "not every enforced profile loaded once by the parser"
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

/// Verifies: STD-SEC-77, M4.9, M19.76 (attack-r35-1; devzfsroot's ruling
/// 1 under (c), the block enforcedonly). Technique: scenario, with each
/// claim's breaker. Oracle: the kernel's policy and systemd's word.
///
/// A pooled machine's upkeep units its timers start -- its pool's scrub,
/// trim, check of its devices and watch of its room: each one's profile held
/// loaded and enforcing at the start, its claim held among the start's, and
/// loaded by the one loader's run, which ended before the machine reached
/// `multi-user.target` -- before the unit's first start and its timer's
/// first firing, where either came at all, never at the unit's own start.
/// Each claim broken by taking the profile away fails, naming it; mended by
/// the loader alone, it holds again, and the mend started no unit of a
/// timer's.
#[test]
fn a_pool_s_upkeep_profiles_are_loaded_at_the_start_before_any_timer_fires() {
    use atomos_config::schema::storage::Upkeep;
    let _machines = qemu::declared(the_pooled_machine());
    let at = workspace();
    let (mut machine, port, root, said) = booted_on_its_pool(&at);
    machine.judged_by_its_journal(BY_THE_LOADER_S_RESTART);
    let since_the_start = |shown: &std::collections::BTreeMap<String, String>, key: &str| {
        shown[key]
            .parse::<u64>()
            .unwrap_or_else(|why| panic!("{key}: {why}: {shown:?}"))
    };
    let loaded = properties_of(
        (port, &root),
        &loader(),
        &["Result", "ExecMainExitTimestampMonotonic"],
    );
    assert_eq!(loaded["Result"], "success", "{loaded:?}");
    let loaded_at = since_the_start(&loaded, "ExecMainExitTimestampMonotonic");
    // Loaded by the start itself, not by a later start of a unit of the
    // upkeep -- its claims' or its timer's: before the machine reached
    // `multi-user.target`, which the claims are asked after.
    let reached = properties_of(
        (port, &root),
        "multi-user.target",
        &["ActiveEnterTimestampMonotonic"],
    );
    let reached_at = since_the_start(&reached, "ActiveEnterTimestampMonotonic");
    assert!(
        loaded_at < reached_at,
        "the one loader loaded the profiles at {loaded_at} us, after the start reached \
         multi-user.target at {reached_at} us"
    );
    let by_timers: Vec<String> = enforced_in(&said)
        .into_iter()
        .filter(|unit| Upkeep::of_unit(unit).is_some_and(Upkeep::timed))
        .collect();
    assert_eq!(
        by_timers,
        Upkeep::LOOKED_AFTER
            .map(|kind| kind.unit(POOL))
            .into_iter()
            .collect::<std::collections::BTreeSet<String>>()
            .into_iter()
            .collect::<Vec<String>>(),
        "the pool's units its timers start, each enforced"
    );
    let patience = Timeout::Answer.duration();
    for unit in &by_timers {
        let profile = unit.trim_end_matches(".service");
        let claim = format!("hardening:apparmor/enforced/{profile}");
        assert!(
            said.contains(&format!("TESTD ok {claim} ")),
            "{claim} was not held at the start:\n{}",
            tail(&said)
        );
        let timer = properties_of(
            (port, &root),
            &format!("{profile}.timer"),
            &["LastTriggerUSecMonotonic"],
        );
        let ran = properties_of((port, &root), unit, &["ExecMainStartTimestampMonotonic"]);
        for (what, at) in [
            (
                "its timer fired",
                since_the_start(&timer, "LastTriggerUSecMonotonic"),
            ),
            (
                "it started",
                since_the_start(&ran, "ExecMainStartTimestampMonotonic"),
            ),
        ] {
            assert!(
                at == 0 || at > loaded_at,
                "{unit}: {what} at {at} us, before the one loader loaded its profile at \
                 {loaded_at} us"
            );
        }
        let broke = machine.broke(&claim, patience);
        // Its breaker plans another answer, as every enforced unit's
        // (expectations/hardening/enforced.rs).
        assert_eq!(
            broke.trim_end(),
            format!(
                "TESTD broke {claim} {}",
                atomos_test_world::answer::Outcome::Otherwise.word()
            )
        );
        let asked = machine.asked_once(&claim, patience);
        assert!(
            asked.starts_with(&format!("TESTD failed {claim} [")) && asked.contains(profile),
            "it did not fail while broken, naming its profile:\n{asked}"
        );
        let mended = machine.mended(&claim, patience);
        assert_eq!(mended.trim_end(), format!("TESTD mended {claim}"));
        let asked = machine.asked_once(&claim, patience);
        assert!(
            asked.starts_with(&format!("TESTD ok {claim} [")),
            "it did not hold once mended:\n{asked}"
        );
        let after = properties_of((port, &root), unit, &["ExecMainStartTimestampMonotonic"]);
        assert_eq!(
            after["ExecMainStartTimestampMonotonic"], ran["ExecMainStartTimestampMonotonic"],
            "{unit} was started by its claim's mend"
        );
    }
    drop(machine);
}

/// The kernel's record of a start of [`UNIT`] systemd refuses for want of
/// its profile: the unconfined manager's child asking the change to a
/// profile the kernel does not hold (`change_onexec`, refused `label not
/// found`). The kernel records it at every start that asks it. In Linux
/// 7.3.10, the recipe's, `aa_change_profile` audits a label not found of a
/// profile not in complain mode (security/apparmor/domain.c:1535-1548,
/// :1650); `aa_audit_file` quiets a refusal only by a quiet mask, empty
/// here, or a quieting audit mode (file.c:131-149), and `aa_audit` by the
/// audit mode alone (audit.c:216-219), which is the profile's where the
/// module's `audit` parameter is normal (include/policy.h:459-462), as a
/// test machine's is; the record is then lost only where the kernel says so
/// -- a backlog past its limit (kernel/audit.c:1936-1960, `audit_lost=`) or
/// printk's rate limit (audit.c:587), which a test image turns off -- and
/// the judge fails a test on either. Measured 2027-01-01 on a pooled
/// machine of Debian's 6.12.123, twenty starts with the profile taken away,
/// each after `systemctl reset-failed` so that systemd's start limit held
/// none back: twenty spawns, twenty records (serials 15 to 34, none
/// missing), each on the console, in the kernel's log and in the journal,
/// no word of loss. So it is wanted wherever a test declares it; a start
/// systemd holds back before spawning asks the kernel nothing. The process
/// that asks is systemd's child in the unit's process-ID namespace of its
/// own (`PrivatePIDs=yes`), `(sd-pidns-child)`, its name cut by the kernel
/// to 15 bytes.
fn refused_for_want_of_its_profile() -> atomos_test_world::refusal::Borne {
    atomos_test_world::refusal::Borne::of(
        "(sd-pidns-child",
        "apparmor",
        "unconfined",
        &format!("change_onexec {}", profile()),
    )
    .expect("an enforcer's refusal")
}

/// The profiles of `enforced`, its units, in order.
fn profiles_of(enforced: &[String]) -> Vec<String> {
    let mut profiles: Vec<String> = enforced
        .iter()
        .map(|unit| unit.trim_end_matches(".service").to_owned())
        .collect();
    profiles.sort_unstable();
    profiles
}

/// What the kernel recorded of the profiles the parser loaded at the start
/// of a machine ([`parser_loads`]).
struct ParserLoads {
    /// The profile of each load, in order: a profile loaded twice is here
    /// twice.
    loads: Vec<String>,
    /// How many of the parser's processes loaded one: one run of the parser
    /// loads each file it is given in a process of its own (three for three
    /// profiles, from one start of the one loader, measurement 0558).
    processes: usize,
}

/// [`ParserLoads`] of the start of the machine reached through `port` as
/// root by `root`'s key: its journal's records of a profile loaded
/// (`apparmor="STATUS"`, `profile_load` or `profile_replace`) whose process
/// is the parser, each load -- a process and its profile -- once however
/// many of the journal's transports carried it.
fn parser_loads((port, root): (u16, &std::path::Path)) -> ParserLoads {
    let status = as_root(
        port,
        root,
        "journalctl --boot --no-pager --output=cat | grep -F 'apparmor=\"STATUS\"' \
         | grep -E 'operation=\"profile_(load|replace)\"' \
         | grep -F 'comm=\"apparmor_parser\"' || true",
    );
    let field = |line: &str, name: &str| {
        line.split_whitespace()
            .find_map(|field| field.strip_prefix(name))
            .map(|value| value.trim_matches('"').to_owned())
    };
    let each: std::collections::BTreeSet<(String, String)> = status
        .lines()
        .filter_map(|line| Some((field(line, "name=")?, field(line, "pid=")?)))
        .collect();
    let processes: std::collections::BTreeSet<&str> =
        each.iter().map(|(_, pid)| pid.as_str()).collect();
    ParserLoads {
        loads: each.iter().map(|(profile, _)| profile.clone()).collect(),
        processes: processes.len(),
    }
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
/// systemd's word, the parser's and the kernel's policy (measurement 0558:
/// whether the parser loads the good profiles where one of them fails).
///
/// The pooled machine with its ARC's profile spoiled, so that the parser
/// refuses it: the one loader fails, naming the profile's file; the unit
/// it confines is refused its start by systemd for want of its profile
/// (`status=231/APPARMOR`) -- never run unconfined -- its claim failing,
/// naming the profile; and every other enforced profile, loaded by the
/// same run of the parser, is listed by the kernel in enforce mode, its
/// unit run under it and its claims held -- but the units a start leaves
/// to their own condition, exactly those ([`skipped_by_their_condition`]),
/// whose claim starts the failed loader and fails closed with it. Escape:
/// ESC-93.
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_profile_that_does_not_compile_is_refused_its_service_and_the_others_run_under_theirs() {
    let _machines = qemu::declared(the_pooled_machine());
    let at = workspace();
    let spoiled =
        [Laid::file(&format!("{PROFILES}/{}", profile()), 0o644, uncompiled()).expect("a place")];
    let own = pooled_built_laying(&at, &spoiled);
    let (mut machine, port) = pooled_started_as(&at, &at, &own, (None, &[]));
    // The start refused for want of its profile: the kernel's record of
    // that refusal excused, and wanted.
    machine.judged_by_its_journal(BY_THE_JOURNAL);
    machine.excusing(refused_for_want_of_its_profile());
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
        &["ActiveState", "Result", "ExecMainStatus"],
    );
    assert_eq!(
        (
            unit["ActiveState"].as_str(),
            unit["Result"].as_str(),
            unit["ExecMainStatus"].as_str()
        ),
        ("failed", "exit-code", EXIT_APPARMOR_PROFILE),
        "{UNIT} was not refused for its profile: {unit:?}"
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
    // The others, loaded by the same run, and their units run under them.
    others_run_under_theirs((port, &root), &said, &loader);
    drop(machine);
}

/// The enforced units but [`UNIT`] that the start `said` answered the
/// claims of, on the machine reached through `port` as root by `root`'s
/// key, whose one loader `loader` failed on [`UNIT`]'s profile: each listed
/// by the kernel in enforce mode, and each run under its profile with its
/// claims held -- but those a start leaves to their own condition
/// ([`skipped_by_their_condition`]), exactly those, whose claim fails
/// closed with the loader.
fn others_run_under_theirs((port, root): (u16, &std::path::Path), said: &str, loader: &str) {
    let others: Vec<String> = enforced_in(said)
        .into_iter()
        .filter(|other| other != UNIT)
        .collect();
    assert!(
        !others.is_empty(),
        "the pooled fixture runs one enforced unit"
    );
    let skipped: Vec<(&str, String)> = others
        .iter()
        .map(String::as_str)
        .filter(|other| {
            properties_of((port, root), other, &["ExecMainStartTimestampMonotonic"])
                ["ExecMainStartTimestampMonotonic"]
                == "0"
        })
        .map(|other| (other, unmet_condition(port, root, other)))
        .collect();
    assert_eq!(
        skipped,
        skipped_by_their_condition(),
        "the units not run are not those a start leaves to their condition"
    );
    for other in others.iter().map(String::as_str) {
        let name = other.trim_end_matches(".service");
        let listed = as_root(
            port,
            root,
            &format!(
                "grep -F '{name} (' {POLICY_PROFILES}; \
                 systemctl show --value --property=AppArmorProfile {other}"
            ),
        );
        assert_eq!(
            listed.lines().collect::<Vec<_>>(),
            [format!("{name} (enforce)").as_str(), name],
            "{other} is not named to run under its profile, enforced:\n{listed}"
        );
        if skipped_by_their_condition()
            .iter()
            .any(|(unit, _)| *unit == other)
        {
            // Left by its condition, its profile enforced all the same; its
            // claim starts the one loader, as its own first start would,
            // and fails closed with it (f174dbd696d).
            let failed = format!("TESTD failed hardening:apparmor/enforced/{name} [");
            assert!(
                said.lines().any(|line| line.contains(&failed)
                    && line.contains(&format!("{loader} did not start"))),
                "{failed} for want of {loader}:\n{}",
                tail(said)
            );
            continue;
        }
        let ran = properties_of(
            (port, root),
            other,
            &[
                "Result",
                "ExecMainStatus",
                "ExecMainStartTimestampMonotonic",
            ],
        );
        assert!(
            ran["Result"] == "success"
                && ran["ExecMainStatus"] == "0"
                && ran["ExecMainStartTimestampMonotonic"] != "0",
            "{other} did not run: {ran:?}"
        );
        let held = format!("TESTD ok hardening:apparmor/enforced/{name} ");
        assert!(said.contains(&held), "{held}:\n{}", tail(said));
    }
}

/// The enforced units a start leaves unrun by their own condition, each
/// with the condition it leaves them by, as systemd says it: the wait for
/// the moment the machine starts again, which runs only once an update
/// has left its reason ([`atomos_config::schema::update::RESTART`]). Any
/// other enforced unit that did not run is a fault.
fn skipped_by_their_condition() -> Vec<(&'static str, String)> {
    vec![(
        atomos_config::schema::update::RESTARTER,
        format!(
            "ConditionDirectoryNotEmpty={}",
            atomos_config::schema::update::RESTART
        ),
    )]
}

/// The condition `unit` was left by on the machine reached through `port`
/// as root by `root`'s key, as its journal of this boot says it -- systemd's
/// "skipped, unmet condition check <condition>" -- held to systemd's own
/// `ConditionResult=no`; empty where it was not left by one.
fn unmet_condition(port: u16, root: &std::path::Path, unit: &str) -> String {
    const UNMET: &str = "unmet condition check ";
    if properties_of((port, root), unit, &["ConditionResult"])["ConditionResult"] != "no" {
        return String::new();
    }
    let journal = as_root(
        port,
        root,
        &format!("journalctl --boot --no-pager --output=cat --unit={unit}"),
    );
    journal
        .lines()
        .find_map(|line| {
            line.split_once(UNMET)
                .map(|(_, condition)| condition.trim().to_owned())
        })
        .unwrap_or_default()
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
/// does not compile: on each of the version's three tries the one loader
/// fails and the unit is refused its start for want of its profile, never
/// run unconfined, and the boot never completes, as the failed loader and
/// the failed unit are failed units; the machine falls back to the version
/// before, which comes up with its profile enforced, reached again on its
/// network by the publisher, whose publication says it fell back.
#[test]
fn a_version_on_trial_whose_profile_does_not_load_falls_back() {
    let (_, tried) = fallen_back(uncompiled(), false);
    // Each try, up to the start again that ends it.
    let attempts: Vec<&str> = tried.split(STARTED_AGAIN).collect();
    assert_eq!(attempts.len(), 3, "not three tries:\n{}", tail(&tried));
    let loader = loader();
    for (each, said) in attempts.iter().enumerate() {
        for failed in [loader.as_str(), UNIT] {
            assert!(
                said.contains(&format!("Failed to start {failed}")),
                "{failed} did not fail on try {each}:\n{}",
                tail(said)
            );
        }
    }
}

/// A version pushed onto a pooled machine with `laid` as its enforced
/// unit's profile, started and waited for until it fell back: on trial
/// three times, then the version before up with its profile enforced and
/// its daemon's summary said, and the publication -- the publisher reaching
/// the machine again on its network -- saying it fell back; what its
/// console said, and what it said from the pushed version's first start to
/// its last try's end. Where the profile `refuses` its service, its
/// refusals are what the test provokes and wants.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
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
    } else {
        machine.excusing(refused_for_want_of_its_profile());
        machine.judged_by_its_journal(BY_THE_JOURNAL);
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

/// How many boots of each way the measurement takes, in turn: one pair,
/// whose counts are the gate (the coordinator, 2026-12-30).
const PAIRS: usize = 1;

/// A drop-in the measurement lays over `unit`, saying `said`.
fn measured_drop_in(unit: &str, said: &[u8]) -> Laid {
    Laid::file(
        &format!("/etc/systemd/system/{unit}.d/50-atomos-measured.conf"),
        0o644,
        said.to_vec(),
    )
    .expect("a place")
}

/// The pool of the pooled fixture (crates/atomos-cli/data/machines/pooled),
/// whose upkeep units are enforced by their kind.
const POOL: &str = "data";

/// What the measurement lays for a boot with nothing enforced: the loader
/// running nothing, and every enforced unit naming no profile -- the same
/// units, the same order, the parser's work alone taken out. Over every
/// unit of [`atomos_config::expectations::ENFORCED`], a kind of every
/// pool's as the fixture's [`POOL`]'s: a drop-in over a unit the machine
/// does not carry is read by nothing.
fn unenforced() -> Vec<Laid> {
    std::iter::once(measured_drop_in(
        &loader(),
        b"[Service]\nExecStart=\nExecStart=/bin/true\n",
    ))
    .chain(
        atomos_config::expectations::ENFORCED
            .iter()
            .map(|enforced| {
                measured_drop_in(&enforced.unit(POOL), b"[Service]\nAppArmorProfile=\n")
            }),
    )
    .collect()
}

/// The enforced units (`atomos_config::expectations::is_enforced`) the
/// machine that said `said` runs: each whose claim of its profile it
/// asked, held or not, in the order of their names -- the claims' own list
/// of the machine, so that a unit that joins the list is measured with the
/// rest, the test unchanged.
fn enforced_in(said: &str) -> Vec<String> {
    let mut units: Vec<String> = said
        .lines()
        .filter_map(|line| {
            let asked = line
                .split_once("TESTD ok ")
                .or_else(|| line.split_once("TESTD failed "))?
                .1;
            let profile = asked
                .strip_prefix("hardening:apparmor/enforced/")?
                .split(' ')
                .next()?;
            let unit = format!("{profile}.service");
            atomos_config::expectations::is_enforced(&unit).then_some(unit)
        })
        .collect();
    units.sort_unstable();
    units.dedup();
    units
}

/// A unit of the image whose command is the parser, as one start showed
/// it.
struct Loader {
    /// Its name.
    name: String,
    /// Its process's run, from its start to its exit, in microseconds.
    run: u64,
    /// Its unit's wall time, from its start, its walls' set-up among it,
    /// to its being active, in microseconds.
    wall: u64,
    /// Whether it was started at all.
    started: bool,
    /// Whether it ran as root holding `CAP_MAC_ADMIN`.
    admin: bool,
}

/// What one start of the pooled machine shows of the loading of its
/// profiles.
struct Loading {
    /// Every unit the image carries whose command is the parser.
    loaders: Vec<Loader>,
    /// The parser's processes the kernel's records of a profile's load
    /// (`apparmor="STATUS"`) name: one a profile, whichever loader ran it.
    parser_processes: usize,
    /// The profile of each load the kernel recorded, in order.
    loads: Vec<String>,
    /// Each enforced unit with the unit it waited on last: of the units it
    /// is ordered after, the one reached last before its start began (the
    /// step `systemd-analyze critical-chain` takes, which answers only once
    /// the start has finished, and a pooled machine's start keeps jobs
    /// queued).
    waited_on: Vec<(String, String)>,
}

/// [`Loading`] as the machine reached through `port` as root by `root`'s
/// key shows it of its start, for its enforced units `enforced`.
fn loading_of((port, root): (u16, &std::path::Path), enforced: &[String]) -> Loading {
    let found = as_root(
        port,
        root,
        &format!("grep -lx 'ExecStart={PARSER} .*' /etc/systemd/system/*.service"),
    );
    let names: Vec<String> = found
        .lines()
        .filter_map(|path| path.rsplit('/').next())
        .map(str::to_owned)
        .collect();
    assert!(!names.is_empty(), "no loader:\n{found}");
    let loaders = names
        .iter()
        .map(|name| {
            let shown = properties_of(
                (port, root),
                name,
                &[
                    "InactiveExitTimestampMonotonic",
                    "ActiveEnterTimestampMonotonic",
                    "ExecMainStartTimestampMonotonic",
                    "ExecMainExitTimestampMonotonic",
                    "User",
                    "CapabilityBoundingSet",
                ],
            );
            let at = |key: &str| {
                shown[key]
                    .parse::<u64>()
                    .unwrap_or_else(|why| panic!("{name}: {key}: {why}: {shown:?}"))
            };
            Loader {
                name: name.clone(),
                run: at("ExecMainExitTimestampMonotonic")
                    .saturating_sub(at("ExecMainStartTimestampMonotonic")),
                wall: at("ActiveEnterTimestampMonotonic")
                    .saturating_sub(at("InactiveExitTimestampMonotonic")),
                started: at("ExecMainStartTimestampMonotonic") != 0,
                admin: matches!(shown["User"].as_str(), "" | "root")
                    && shown["CapabilityBoundingSet"]
                        .split_whitespace()
                        .any(|capability| capability == "cap_mac_admin"),
            }
        })
        .collect();
    let loads = parser_loads((port, root));
    let waited_on = enforced
        .iter()
        .map(|unit| {
            let last = as_root(
                port,
                root,
                &format!(
                    "start=$(systemctl show --value --property=InactiveExitTimestampMonotonic \
                     {unit}) && for after in $(systemctl show --value --property=After {unit}); \
                     do echo \"$(systemctl show --value \
                     --property=ActiveEnterTimestampMonotonic -- \"$after\") $after\"; done | awk \
                     -v start=\"$start\" '$1 > 0 && $1 <= start && $1 >= best {{ best = $1; \
                     last = $2 }} END {{ print last }}'"
                ),
            );
            (unit.clone(), last.trim().to_owned())
        })
        .collect();
    Loading {
        loaders,
        parser_processes: loads.processes,
        loads: loads.loads,
        waited_on,
    }
}

/// A machine the paired boots measure, built from the pooled fixture: a row
/// of [`MEASURED`].
struct Measured {
    /// The machine, as its lines name it, and the directory of the
    /// workspace it is built and started in.
    name: &'static str,
    /// The form of the pooled fixture it is built in -- one of
    /// [`crate::common::fixtures::FORMS`] -- none for the fixture as it is.
    form: Option<&'static Form>,
}

/// The machines the paired boots measure, each with the whole of
/// [`atomos_config::expectations::ENFORCED`] it runs ([`enforced_in`]): the
/// pooled fixture as it is (measurement 0558); and the same machine
/// providing a network ([`PROVIDING`]), which serves its DNS over TLS and
/// so runs the resolver's front under its own profile beside the pooled
/// machine's (built before D-20270101-0213, so it stays; measurement
/// 0596).
const MEASURED: [Measured; 2] = [
    Measured {
        name: "pooled",
        form: None,
    },
    Measured {
        name: "providing",
        form: Some(&PROVIDING),
    },
];

/// The resolver's front of DNS over TLS, which runs under its own profile,
/// enforced, where a machine serves DNS over TLS.
const FRONT: &str = atomos_config::schema::dns::SERVED_UNIT;

/// The moments of one start the paired boots compare, in microseconds of
/// the boot.
struct Moments {
    /// The loaders' runs, summed.
    run: u64,
    /// The loaders' wall times, summed.
    wall: u64,
    /// Each enforced unit, with when it became active.
    units: Vec<(String, u64)>,
    /// When `local-fs.target` was reached.
    local_fs: u64,
    /// When `multi-user.target` was reached.
    multi_user: u64,
}

/// What loading the profiles adds to a start, by the pair of starts
/// `enforced` and `unenforced`: each moment of the one less the other's, in
/// microseconds, one the enforced start reached sooner below zero -- a
/// difference of the pair, never a moment of either start.
fn added(enforced: &Moments, unenforced: &Moments) -> String {
    let less = |this: u64, that: u64| i128::from(this) - i128::from(that);
    let units: Vec<String> = enforced
        .units
        .iter()
        .map(|(unit, at)| {
            let before = unenforced
                .units
                .iter()
                .find(|(other, _)| other == unit)
                .map_or_else(
                    || panic!("{unit} was not measured unenforced"),
                    |(_, before)| *before,
                );
            format!("{unit}={}", less(*at, before))
        })
        .collect();
    format!(
        "loader-run {} loader-wall {} units [{}] local-fs {} multi-user {}",
        less(enforced.run, unenforced.run),
        less(enforced.wall, unenforced.wall),
        units.join(" "),
        less(enforced.local_fs, unenforced.local_fs),
        less(enforced.multi_user, unenforced.multi_user),
    )
}

/// What the machine reached through `port` as root by `root`'s key shows of
/// the resolver's front of DNS over TLS ([`FRONT`]), which it serves at
/// `address`: its profile listed by the kernel in enforce mode, its unit
/// attached to it and its process running under it, and a name asked over
/// TLS there answered, as a client of the router's network asks one.
fn the_front_answers_under_its_profile((port, root): (u16, &std::path::Path), address: &str) {
    let name = FRONT.trim_end_matches(".service");
    let shown = as_root(
        port,
        root,
        &format!(
            "grep -F '{name} (' {POLICY_PROFILES}; \
             systemctl show --value --property=AppArmorProfile {FRONT}; \
             printf '%s\\n' \"$(cat /proc/$(systemctl show --value --property=MainPID \
             {FRONT})/attr/apparmor/current)\"; \
             dig +tls +tries=3 +time=5 +short @{address} localhost A"
        ),
    );
    let confined = format!("{name} (enforce)");
    assert_eq!(
        shown.lines().collect::<Vec<_>>(),
        [confined.as_str(), name, confined.as_str(), "127.0.0.1"],
        "{FRONT} did not answer over TLS under its profile, enforced:\n{shown}"
    );
}

/// What the enforced start of the machine whose configuration is at
/// `configuration`, reached through `port` as root by `root`'s key, holds
/// of its enforced units `enforced`, beside its `loading` and the loaders
/// `started`: one loader -- one run of the parser, its one command -- and
/// one root process holding the right to load the policy, for the whole
/// list, each profile loaded once; nothing refused by `AppArmor` in the
/// boot's journal; and, where it serves DNS over TLS, its front answering
/// under its profile ([`the_front_answers_under_its_profile`]).
fn held_as_enforced(
    (port, root): (u16, &std::path::Path),
    configuration: &std::path::Path,
    enforced: &[String],
    (loading, started): (&Loading, &[&Loader]),
) {
    let admins = started.iter().filter(|loader| loader.admin).count();
    assert_eq!(
        (started.len(), admins),
        (1, 1),
        "not one loader for {enforced:?}"
    );
    assert_eq!(loading.loads, profiles_of(enforced), "{enforced:?}");
    let denied = as_root(
        port,
        root,
        "journalctl --boot --no-pager --output=cat | grep -F 'apparmor=\"DENIED\"' || true",
    );
    assert!(
        denied.trim().is_empty(),
        "AppArmor refused something in the boot:\n{denied}"
    );
    if enforced.iter().any(|unit| unit == FRONT) {
        let address = atomos_config::schema::dns::served_addresses(
            &crate::acceptance::vm::assembled(configuration),
        )
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("{FRONT} runs where no address is served"));
        the_front_answers_under_its_profile((port, root), &address);
    }
}

/// One start of the machine built in `here` with the passphrase `own`, as
/// the `pair`th pair's `way` -- `laid` over its root, nothing or
/// [`unenforced`]: what it holds and prints as the paired boots say
/// ([`what_loading_the_enforced_profiles_costs_the_start_is_measured_in_pairs`]),
/// and its moments.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn measured_start(
    here: &std::path::Path,
    own: &str,
    (way, laid): (&str, &[Laid]),
    pair: usize,
) -> Moments {
    let configuration = here.join("pooled.atomos.yaml");
    crate::acceptance::building::laying(here, &configuration, laid);
    let (mut machine, port) = pooled_started_as(here, here, own, (None, &[]));
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    let enforced = enforced_in(&said);
    assert!(
        !enforced.is_empty(),
        "{way}: no enforced unit:\n{}",
        tail(&said)
    );
    // Enforced where it is meant to be: the boots compared differ in the
    // parser's work.
    for unit in &enforced {
        let held = format!(
            "TESTD ok hardening:apparmor/enforced/{} ",
            unit.trim_end_matches(".service")
        );
        assert_eq!(said.contains(&held), way == "enforced", "{way}: {unit}");
    }
    let root = here.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    let loading = loading_of((port, &root), &enforced);
    let started: Vec<&Loader> = loading
        .loaders
        .iter()
        .filter(|loader| loader.started)
        .collect();
    let admins = started.iter().filter(|loader| loader.admin).count();
    if way == "enforced" {
        held_as_enforced(
            (port, &root),
            &configuration,
            &enforced,
            (&loading, started.as_slice()),
        );
    }
    for loader in &started {
        eprintln!(
            "MEASURED loader {way} {pair} {} run {} wall {}",
            loader.name, loader.run, loader.wall
        );
    }
    let reached = |unit: &str| {
        let shown = properties_of((port, &root), unit, &["ActiveEnterTimestampMonotonic"]);
        shown["ActiveEnterTimestampMonotonic"]
            .parse::<u64>()
            .unwrap_or_else(|why| panic!("{unit}: {why}: {shown:?}"))
    };
    let moments = Moments {
        run: started.iter().map(|loader| loader.run).sum(),
        wall: started.iter().map(|loader| loader.wall).sum(),
        units: enforced
            .iter()
            .map(|unit| (unit.clone(), reached(unit)))
            .collect(),
        local_fs: reached("local-fs.target"),
        multi_user: reached("multi-user.target"),
    };
    eprintln!(
        "MEASURED enforced {way} {pair} loaders {} parser-processes {} mac-admin {admins} \
         loader-run {} loader-wall {} profiles-loaded {} waited-on [{}] units [{}] local-fs {} \
         multi-user {}",
        started.len(),
        loading.parser_processes,
        moments.run,
        moments.wall,
        loading.loads.len(),
        loading
            .waited_on
            .iter()
            .map(|(unit, last)| format!("{unit}<-{last}"))
            .collect::<Vec<_>>()
            .join(" "),
        moments
            .units
            .iter()
            .map(|(unit, at)| format!("{unit}={at}"))
            .collect::<Vec<_>>()
            .join(" "),
        moments.local_fs,
        moments.multi_user,
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    moments
}

/// Measures: what loading the enforced profiles costs the start (the
/// coordinator's ruling of 2026-12-29, its fourth condition, and of
/// 2026-12-30 on simpler-r31 E2; D-20261230-1133: the gate of every name
/// that joins `ENFORCED`; the coordinator's ruling of 2027-01-01: a row for
/// each machine). Technique: for each machine of [`MEASURED`] -- the pooled
/// fixture, and the same machine providing a network, which runs the
/// resolver's front of DNS over TLS -- paired boots of one build, in turn
/// as built and with the loader's work taken out ([`unenforced`]), over
/// every unit of `ENFORCED` the machine runs ([`enforced_in`]). Holds, at
/// every enforced start, one loader started, one run of the parser that
/// loaded every enforced profile, one root process holding
/// `CAP_MAC_ADMIN`, whatever the list's length, and nothing refused by
/// `AppArmor`; and where the machine serves DNS over TLS, its front running
/// under its profile, enforced, and answering a name over TLS. Printed as
/// `MEASURED machine` and the machine's name before its boots; then for
/// each boot as `MEASURED enforced`: the way, the loaders started (each one
/// run of the parser, its one command), the parser's processes, the root
/// processes holding `CAP_MAC_ADMIN`, the loaders' runs and wall times
/// summed, the profiles loaded, each enforced unit with the unit it waited
/// on last (a loader there lay on its path), and when each enforced unit,
/// the local file systems and the machine's start were reached, in
/// microseconds of the boot; and a `MEASURED loader` line for each loader
/// started; and for each pair as `MEASURED added`: the machine, the pair,
/// and each of those moments of the enforced boot less the unenforced
/// one's, in microseconds ([measurement 0558]; measurement
/// 0596).
///
/// [measurement 0558]: ../../../../docs/measurements/0558-one-loader-for-every-enforced-apparmor-profile.md
#[test]
#[ignore = "a measurement: run it with --ignored when what loading the enforced profiles costs a start is asked again, and for every name that joins ENFORCED (D-20261230-1133)"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn what_loading_the_enforced_profiles_costs_the_start_is_measured_in_pairs() {
    // Each boot let go of before the next.
    let _machines = qemu::declared(the_pooled_machine());
    let at = workspace();
    let unenforced = unenforced();
    for measured in &MEASURED {
        let here = at.directory(measured.name);
        let own = match measured.form {
            Some(form) => pooled_built_laying_as(&here, &[], form),
            None => pooled_built(&here),
        };
        eprintln!("MEASURED machine {}", measured.name);
        for pair in 0..PAIRS {
            let enforced = measured_start(&here, &own, ("enforced", &[][..]), pair);
            let taken_out = measured_start(&here, &own, ("unenforced", &unenforced[..]), pair);
            eprintln!(
                "MEASURED added {} {pair} {}",
                measured.name,
                added(&enforced, &taken_out)
            );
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

/// What the paired boots lay for the boot with the observer unenforced. One
/// loader loads every enforced profile of the machine (D-20261230-1133 as
/// amended, the one loader), so the observer's loading cannot be taken out
/// alone: as [`unenforced`] lays it, the loader runs nothing and no
/// enforced unit names a profile, the observer among them.
fn overlap_unenforced() -> Vec<Laid> {
    unenforced()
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
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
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
    let loader = loader();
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
fn confined_test(enforced: &[String]) -> String {
    format!(
        "tests:\n  - name: pods-confined\n    command: [/run/confined, confined, {k3s}, \
         /run/confined.tar, {drop_ins}, {POLICY_PROFILES}, {enforced}]\n    timeout: 10min\n    \
         files:\n      - from: ./confined\n        to: /run/confined\n        mode: \"0755\"\n      \
         - from: ./confined.tar\n        to: /run/confined.tar\n        mode: \"0644\"\n",
        k3s = atomos_config::project::K3S_PROGRAM,
        drop_ins = atomos_config::project::K3S_SETTINGS_DROP_INS,
        enforced = enforced.join(", "),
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
/// kernel holds no profile but containerd's and the image's enforced ones
/// -- the member's every unit of `ENFORCED`, its pool's ARC and host ID's,
/// its pool's upkeep and its device vault's two --, each enforcing: the
/// parser, on the member for containerd as for the enforced profiles'
/// loader, was run by those two alone; and every claim holds, the parser's
/// among them. The list is what the member's configuration enforces
/// (`atomos_config::expectations::enforced_on`), never one written here;
/// the program's judge of it is broken by the program's own tests over
/// fixed lists (the module `tests` below).
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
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
    // The profiles the kernel is to hold beside containerd's: the member's
    // own enforced ones, as its configuration says them.
    let units = atomos_config::expectations::enforced_on(&crate::acceptance::vm::assembled(&node));
    let enforced = profiles_of(&units);
    assert!(
        enforced.len() > 1 && enforced.iter().any(|enforced| enforced == profile()),
        "the member enforces its ARC's profile and its vault's: {enforced:?}"
    );
    let written = std::fs::read_to_string(&node).expect("the member's file");
    std::fs::write(&node, format!("{written}\n{}", confined_test(&enforced)))
        .expect("the member's test");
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
        atomos_config::expectations::PARSER_RUN_BY_THE_LOADER_ALONE.to_owned(),
        format!("hardening:apparmor/enforced/{}", profile()),
        "k3s:ready".to_owned(),
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
}

#[cfg(test)]
mod tests {
    //! The pod's program's own tests, judged without a machine.

    use std::path::Path;

    use super::CONFINED;

    /// Verifies: STD-SEC-38, M4.9 (the review of tracereds, finding 1).
    /// Technique: the program's own decision tables, built by `rustc
    /// --test` as the test builds the program itself, by `rustc` alone.
    /// Oracle: specification.
    ///
    /// The judge of the kernel's list in [`CONFINED`]'s program holds only a
    /// list that is exactly the one wanted -- a profile held beyond it, one
    /// lacking, one in complain mode each failing it -- and refuses a list
    /// to judge by that names a profile empty or twice: its tests, built and
    /// run here, each pass, and there are as many as it holds.
    #[test]
    fn the_pod_program_s_judge_fails_a_list_held_beyond_or_lacking() {
        let at = tempfile::tempdir().expect("a directory");
        let built = at.path().join("confined-tests");
        let out = atomos_testkit::run::command("rustc")
            .args(["--edition", "2024", "-D", "warnings", "--test", "-o"])
            .arg(&built)
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join(CONFINED))
            .output()
            .expect("rustc runs");
        assert!(
            out.status.success(),
            "rustc built no tests of {CONFINED}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let ran = atomos_testkit::run::command(&built)
            .output()
            .expect("the tests run");
        let said = String::from_utf8_lossy(&ran.stdout);
        assert!(ran.status.success(), "{said}");
        assert!(
            said.contains("test result: ok. 2 passed; 0 failed"),
            "{said}"
        );
    }
}
