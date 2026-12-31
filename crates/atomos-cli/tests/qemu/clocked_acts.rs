// SPDX-License-Identifier: Apache-2.0

//! The minimum's check says its act done (roadmap M24.107; the brief
//! readinessbyact): `atomos-update-floor.service` is a unit whose program
//! says `READY=1` at its act's successful end, so that systemd's early
//! count of its command (roadmap M24.79) is a said failure,
//! `Result=protocol`, never a silent success. The machine is [`super`]'s
//! saved one, built on trial and started as [`super::trial::started_offline`]
//! starts it.
//!
//! Technique: a property over runs -- the check started again and again
//! under load, each start's outcome sorted -- and fault injection: the
//! program's word taken from it, so that it ends after its act and before
//! `READY=1`. Oracles: `sd_notify(3)` and `sd_notify_barrier(3)` -- a
//! `Type=notify` unit is started once its main process said `READY=1` --
//! and systemd 257.13's `service_sigchld_event` (`src/core/service.c`): a
//! main process of a unit with `NotifyAccess=main` that ends with success
//! before it said so fails the start with the result `protocol`; decision
//! 0078 and Q-383: a version whose check failed is never marked good.

use atomos_qemu::machine;
use atomos_test_image::fitting::Laid;
use atomos_testkit::qemu::{self, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::trial::{
    MARKED_GOOD, NOT_COMPLETE, assessed, built_on_trial, built_on_trial_laying, started_offline,
};
use super::{SAVED_CONFIGURATION, THE_MINIMUM_S_CHECK};
use crate::acceptance::booted::tail;
use crate::acceptance::pooled::as_root;
use crate::acceptance::vm::{changed_in_its_project, root_logs_in};

/// How many times the probe starts the check at the most, and how many
/// seconds it starts it for at the most: whichever ends first. The
/// study's probe ran 7,710 starts in 5,000 s for its 2 early counts; a
/// test asks the property of what it can run, and says how many it ran.
const STARTS: (u32, u32) = (200, 600);

/// The probe: the check of the minimum ([`THE_MINIMUM_S_CHECK`]) stopped
/// and started again, `starts.0` times or for `starts.1` seconds, alone --
/// what requires it neither stopped nor started -- each start's rate count
/// reset, while two busy loops per processor and two loops of unit starts
/// load the machine (the study's loads, rootsignalwall-report.md §2 (e)).
/// Each start is sorted: started, its pass there (`pass`, taken away
/// after each stop -- its directory is kept across starts -- and looked
/// for as the start returns); refused by systemd as `protocol`, a said
/// early count; started without its pass, a silent success; or failed
/// otherwise. Its last line counts them; every start that is neither of
/// the first two is named on a line of its own before it. The check is
/// started once more after, unloaded -- five times at the most, as an
/// early count may strike that start too -- so that the machine is left
/// as found.
fn probe(pass: &str, (starts, seconds): (u32, u32)) -> String {
    format!(
        "unit={THE_MINIMUM_S_CHECK}; pass={pass}; loads=; \
         for i in $(seq $((2 * $(nproc)))); do (while :; do :; done) & loads=\"$loads $!\"; done; \
         for i in 1 2; do (while systemd-run --quiet --wait --collect \
         --service-type=oneshot true; do :; done) & loads=\"$loads $!\"; done; \
         ready=0; said=0; silent=0; other=0; n=0; end=$((SECONDS + {seconds})); \
         while [ $n -lt {starts} ] && [ $SECONDS -lt $end ]; do n=$((n + 1)); \
         systemctl stop --job-mode=ignore-dependencies $unit; rm -f $pass; \
         systemctl reset-failed $unit 2>/dev/null; \
         systemctl start --job-mode=ignore-dependencies $unit 2>/dev/null; rc=$?; \
         had=0; [ -e $pass ] && had=1; \
         result=$(systemctl show -P Result $unit); \
         if [ $rc = 0 ] && [ $had = 1 ]; then ready=$((ready + 1)); \
         elif [ $rc != 0 ] && [ \"$result\" = protocol ]; then said=$((said + 1)); \
         elif [ $rc = 0 ]; then silent=$((silent + 1)); echo \"start $n: started, no pass\"; \
         else other=$((other + 1)); echo \"start $n: failed with $rc, $result\"; fi; \
         done; \
         kill $loads 2>/dev/null; wait 2>/dev/null; \
         for i in 1 2 3 4 5; do systemctl stop --job-mode=ignore-dependencies $unit; \
         systemctl reset-failed $unit 2>/dev/null; \
         systemctl start --job-mode=ignore-dependencies $unit 2>/dev/null && break; done; \
         echo \"starts $n started $ready protocol $said silent $silent other $other\""
    )
}

/// The counts the probe's last line says ([`probe`]): the starts, those
/// started with their pass, those refused as `protocol`, those started
/// without their pass, and those that failed otherwise; none where the
/// line is not there.
fn probe_s_counts(said: &str) -> Option<[u32; 5]> {
    let words: Vec<&str> = said.lines().last()?.split_whitespace().collect();
    let [
        "starts",
        n,
        "started",
        ready,
        "protocol",
        protocol,
        "silent",
        silent,
        "other",
        other,
    ] = words.as_slice()
    else {
        return None;
    };
    let read = |word: &str| word.parse().ok();
    Some([
        read(n)?,
        read(ready)?,
        read(protocol)?,
        read(silent)?,
        read(other)?,
    ])
}

/// What of the check's unit the test asks systemd: its readiness, and
/// decision 0327's form of root that opens a local socket.
const FORM: [&str; 7] = [
    "Type",
    "NotifyAccess",
    "RemainAfterExit",
    "RestrictAddressFamilies",
    "PrivateUsers",
    "TemporaryFileSystem",
    "BindReadOnlyPaths",
];

/// What its own `/run` may show the check: the notify socket, and the
/// time service's interface, its socket's directory, which it asks
/// whether the clock is set (decision 0207, D-20261224-1329-4).
const SHOWN: [&str; 2] = [
    "/run/systemd/notify",
    "/run/atomos-time/de.ts13.atomos.Time",
];

/// The command that asks systemd the check's unit's [`FORM`], each
/// property a line of its own, `Name=value`.
fn the_form_asked() -> String {
    let asked: Vec<String> = FORM.iter().map(|name| format!("-p {name}")).collect();
    format!("systemctl show {} {THE_MINIMUM_S_CHECK}", asked.join(" "))
}

/// What of the form `shown` ([`the_form_asked`]) does not hold, each as
/// systemd said it: `Type=notify`, `NotifyAccess=main`,
/// `RemainAfterExit=yes`, `AF_UNIX` alone, a user namespace of its own,
/// `/run` among its temporary file systems, and the notify socket bound
/// into it, with nothing bound beside it but what [`SHOWN`] names. None
/// where the form holds.
fn unheld(shown: &str) -> Vec<String> {
    let said = |name: &str| {
        shown
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .unwrap_or_default()
    };
    let mut unheld = Vec::new();
    for (name, value) in [
        ("Type", "notify"),
        ("NotifyAccess", "main"),
        ("RemainAfterExit", "yes"),
        ("RestrictAddressFamilies", "AF_UNIX"),
        ("PrivateUsers", "yes"),
    ] {
        if said(name) != value {
            unheld.push(format!("{name}={}", said(name)));
        }
    }
    let temporary = paths_of(said("TemporaryFileSystem"));
    if !temporary.contains(&"/run") {
        unheld.push(format!(
            "TemporaryFileSystem={}",
            said("TemporaryFileSystem")
        ));
    }
    let bound = paths_of(said("BindReadOnlyPaths"));
    if !(bound.contains(&SHOWN[0]) && bound.iter().all(|path| SHOWN.contains(path))) {
        unheld.push(format!("BindReadOnlyPaths={}", said("BindReadOnlyPaths")));
    }
    unheld
}

/// The paths of a list of mounts as `systemctl show` says it: each entry
/// `[-]path[:destination[:options]]`, by its path.
fn paths_of(value: &str) -> Vec<&str> {
    value
        .split_whitespace()
        .filter_map(|entry| entry.trim_start_matches('-').split(':').next())
        .collect()
}

/// Verifies: M24.107. Technique: property over runs. Oracle: `sd_notify(3)`,
/// `sd_notify_barrier(3)`, systemd's `service_sigchld_event`.
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_minimum_s_check_started_again_and_again_under_load_never_starts_without_its_act() {
    // The saved machine on trial, started once (`started_offline`).
    let _machines = qemu::declared(Machines::of(
        1,
        super::memory_on_trial(),
        machine::Display::OF_A_MACHINE,
    ));
    // Requirement: the brief readinessbyact, its claim -- the study's
    // probe (rootsignalwall-report.md §2 (e)) turned into a test of the
    // unit as the image ships it: started again and again under load,
    // never a start systemd counts done before the check's act -- its
    // pass, which it leaves before it says `READY=1` -- is there. An early
    // count is said (`Result=protocol`), and counted, never judged: how
    // often systemd's race strikes is the machine's load's to decide
    // (CONTRIBUTING.md §5d rule 45). Before, a oneshot, the study counted 2
    // silent early successes in 7,710 starts on 257.
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = changed_in_its_project(&at, SAVED_CONFIGURATION, |fixture| fixture);
    built_on_trial(&at, &configuration, (false, false));
    let root = at.join("keys/ssh-root");
    let (machine, port) = started_offline(&at, 0, (false, false));
    let said = plain(&machine.waiting_for(
        &format!("{MARKED_GOOD}, or {NOT_COMPLETE}"),
        Timeout::Boot.duration(),
        |said| assessed(said),
    ));
    assert!(
        said.contains(MARKED_GOOD) && said.contains(&format!("Started {THE_MINIMUM_S_CHECK}")),
        "the version on trial was not marked good on its check's word:\n{}",
        tail(&said)
    );
    root_logs_in(&machine, port, &root);
    // The form as systemd reads it with every drop-in: no claim asks it,
    // as `hardening:manager_out_of_reach` asks running units alone and the
    // check ends within seconds.
    let form = as_root(port, &root, &the_form_asked());
    let unheld = unheld(&form);
    assert!(
        unheld.is_empty(),
        "the check is not held to the form of a unit of root's whose program says its act \
         done: {unheld:?}\n{form}"
    );
    let probed = as_root(port, &root, &probe(atomos_version_floor::PASS, STARTS));
    let Some([starts, started, protocol, silent, other]) = probe_s_counts(&probed) else {
        panic!("the probe counted nothing:\n{probed}");
    };
    eprintln!(
        "{starts} starts of {THE_MINIMUM_S_CHECK} under load: {started} started with its pass, \
         {protocol} counted early and said (Result=protocol), {silent} started without it, \
         {other} failed otherwise"
    );
    assert!(
        silent == 0 && other == 0 && started > 0 && starts == started + protocol,
        "a start of the check was counted done without its act, or failed otherwise:\n{probed}"
    );
    let left = as_root(
        port,
        &root,
        &format!(
            "systemctl is-active {THE_MINIMUM_S_CHECK}; cat {}",
            atomos_version_floor::PASS
        ),
    );
    assert_eq!(
        left.lines().next(),
        Some("active"),
        "the probe left the check other than it found it:\n{left}"
    );
}

/// The drop-in the test image lays over the check's unit at boot: its
/// program's word taken from it -- the notify socket named as none, so
/// that it does its act, leaves its pass and ends with success, telling
/// nobody -- a program ended after its act and before `READY=1`, as
/// systemd's early count ends it for systemd.
fn unheard() -> Laid {
    let path = format!("/etc/systemd/system/{THE_MINIMUM_S_CHECK}.d/96-atomos-test-unheard.conf");
    Laid::file(
        &path,
        0o644,
        b"[Service]\nEnvironment=NOTIFY_SOCKET=\n".to_vec(),
    )
    .unwrap_or_else(|why| panic!("{path}: {why}"))
}

/// What systemd says of a unit whose main process ended before it said
/// `READY=1`.
const PROTOCOL: &str = "Failed with result 'protocol'";

/// Verifies: M24.107. Technique: fault-injection. Oracle: systemd's
/// `service_sigchld_event`, decision 0078 and Q-383.
#[test]
fn a_check_that_ends_after_its_act_and_before_its_word_fails_and_its_version_is_not_marked_good() {
    // The saved machine on trial, started once (`started_offline`).
    let _machines = qemu::declared(Machines::of(
        1,
        super::memory_on_trial(),
        machine::Display::OF_A_MACHINE,
    ));
    // Requirement: the brief readinessbyact -- a planted early end: the
    // check's program ended after its act, its pass left, and before
    // `READY=1`, as systemd's early count ends it for systemd, ends in
    // `Result=protocol`, the check failed, and the version on trial is not
    // marked good -- `boot-complete.target`, which requires the check,
    // fails its dependency, and `systemd-bless-boot` never runs (decision
    // 0078, Q-383). As a oneshot, the same end was the check's success.
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = changed_in_its_project(&at, SAVED_CONFIGURATION, |fixture| fixture);
    built_on_trial_laying(&at, &configuration, (false, false), &[unheard()]);
    let (machine, _) = started_offline(&at, 0, (false, false));
    // Both lines waited for: systemd writes its own status line to the
    // console as it happens, and its journal's line of the result as
    // journald forwards it, which can come later.
    let failed = |said: &str| {
        said.lines()
            .any(|line| line.contains(THE_MINIMUM_S_CHECK) && line.contains(PROTOCOL))
    };
    let said = plain(&machine.waiting_for(
        &format!("{MARKED_GOOD}, or {NOT_COMPLETE} and {PROTOCOL}"),
        Timeout::Boot.duration(),
        |said| {
            let said = plain(said);
            said.contains(MARKED_GOOD) || (assessed(&said) && failed(&said))
        },
    ));
    assert!(
        failed(&said),
        "the check that ended before its word did not fail as protocol:\n{}",
        tail(&said)
    );
    assert!(
        said.contains(NOT_COMPLETE) && !said.contains(MARKED_GOOD),
        "a version whose check ended before its word was marked good, or its boot not failed:\n{}",
        tail(&said)
    );
}

#[cfg(test)]
mod tests {
    //! The probe's count read.

    use super::{probe_s_counts, unheld};

    /// Requirement: the probe's last line is read as its counts, and
    /// anything else as none. Technique: equivalence partitioning -- the
    /// line, starts named before it, a line cut, a word not a number, and
    /// nothing. Oracle: [`super::probe`]'s last line as it writes it.
    #[test]
    fn the_probe_s_last_line_is_read_as_its_counts() {
        assert_eq!(
            probe_s_counts(
                "start 4: started, no pass\nstarts 9 started 7 protocol 1 silent 1 other 0\n"
            ),
            Some([9, 7, 1, 1, 0])
        );
        assert_eq!(
            probe_s_counts("starts 9 started 7 protocol 1 silent 1\n"),
            None
        );
        assert_eq!(
            probe_s_counts("starts 9 started 7 protocol x silent 1 other 0"),
            None
        );
        assert_eq!(probe_s_counts(""), None);
    }

    /// The form as systemd 257 says it of the check's unit where the clock
    /// can be set.
    const HELD: &str = "Type=notify\nNotifyAccess=main\nRemainAfterExit=yes\n\
                        RestrictAddressFamilies=AF_UNIX\nPrivateUsers=yes\n\
                        TemporaryFileSystem=/dev/shm:mode=1777 /run\n\
                        BindReadOnlyPaths=/run/systemd/notify:/run/systemd/notify:rbind \
                        -/run/atomos-time/de.ts13.atomos.Time:\
                        /run/atomos-time/de.ts13.atomos.Time:rbind\n";

    /// Requirement: the check's unit is held to decision 0327's form as
    /// systemd reads it, every drop-in with it, and each way it can be
    /// lost is named (the review of readinessbyact, finding 2). Technique:
    /// equivalence partitioning -- the form held, then each property
    /// taken away or widened once. Oracle: systemd.exec(5),
    /// `TemporaryFileSystem=`, `BindReadOnlyPaths=`,
    /// `RestrictAddressFamilies=`, `PrivateUsers=`; decision 0327.
    #[test]
    fn the_check_s_form_is_read_as_systemd_says_it_and_each_loss_named() {
        assert_eq!(unheld(HELD), Vec::<String>::new());
        assert_eq!(
            unheld(&HELD.replace(
                " -/run/atomos-time/de.ts13.atomos.Time:/run/atomos-time/de.ts13.atomos.Time:rbind",
                ""
            )),
            Vec::<String>::new(),
            "the time service's interface is shown only where the clock can be set"
        );
        for (from, to, named) in [
            ("Type=notify", "Type=oneshot", "Type=oneshot"),
            ("NotifyAccess=main", "NotifyAccess=all", "NotifyAccess=all"),
            (
                "RemainAfterExit=yes",
                "RemainAfterExit=no",
                "RemainAfterExit=no",
            ),
            (
                "AF_UNIX\n",
                "AF_UNIX AF_INET\n",
                "RestrictAddressFamilies=AF_UNIX AF_INET",
            ),
            ("PrivateUsers=yes", "PrivateUsers=no", "PrivateUsers=no"),
            (
                "mode=1777 /run\n",
                "mode=1777\n",
                "TemporaryFileSystem=/dev/shm:mode=1777",
            ),
            (
                "atomos.Time:rbind\n",
                "atomos.Time:rbind /run/systemd/private:/run/systemd/private:rbind\n",
                "BindReadOnlyPaths=",
            ),
            (
                "BindReadOnlyPaths=/run/systemd/notify:/run/systemd/notify:rbind ",
                "BindReadOnlyPaths=",
                "BindReadOnlyPaths=-/run/atomos-time",
            ),
        ] {
            let broken = HELD.replace(from, to);
            assert_ne!(broken, HELD, "{from}");
            let unheld = unheld(&broken);
            assert!(
                unheld.len() == 1 && unheld[0].starts_with(named),
                "{from} -> {to}: {unheld:?}"
            );
        }
        assert_eq!(unheld("").len(), 7, "nothing said holds nothing");
    }
}
