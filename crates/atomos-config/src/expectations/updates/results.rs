// SPDX-License-Identifier: Apache-2.0

//! The claims that each act of the updater proves its own precondition, and
//! that a successor starts by its predecessor's result, never by its unit's
//! state (roadmap M9.100 to M9.103; the study earlydone, roadmap M24.79 as
//! amended 2026-12-28): systemd 257 may count a command of a unit alone in
//! its PID namespace (`PrivatePIDs=yes`) as done while its program still
//! runs, and start what comes after it.
//!
//! - `updates:raise_proves_marked` ([`raise_proves_marked`]): each step of
//!   the raise that writes the TPM refuses a boot on trial, stood in for in
//!   a mount namespace of the claim's own, whatever started it.
//! - `updates:floor_passed` ([`floor_passed`]): `boot-complete.target`
//!   asserts the check of the minimum's own pass, which is there exactly
//!   where the check passed.
//! - `updates:trial_restarts_by_its_reason`
//!   ([`trial_restarts_by_its_reason`]): the trial's start again is started
//!   by the reason the fallback leaves, never by its success.
//!
//! Each claim is the same on every machine that carries the updater, but
//! where it is declared: its commands are worked out once for the program
//! ([`Same`]), not again for every machine and every derivation of a
//! machine's claims.

use std::sync::LazyLock;

use atomos_test_world::claim::Argv;

use super::{WAITED, waited_at_most};
use crate::expectations::{Breaker, Check, Expectation, Level, Origin};
use crate::schema::update::{
    ADMISSION, FALLBACK, FLOOR, FLOOR_TIMEOUT, PROGRAM, REBOOT, TRIAL_REASON, TRIAL_RESTART,
};

/// The command that holds where each step of the raise that writes the
/// TPM, `atomos-update floor record` and `floor raise`, refuses on a boot
/// the boot's assessment says is on trial -- 1, saying what it did not
/// write -- however it was started (roadmap M9.100): its own read of the
/// assessment, never its unit's condition, which systemd 257 may count as
/// passed while it still runs. The boot on trial is stood in for in a
/// mount namespace of the claim's own (`unshare -m`): `vars`, the firmware's
/// variables, and `esp`, the ESP, each a `tmpfs` mounted by `mount`, the
/// variable `LoaderBootCountPath` naming the system entry of the version
/// that runs, as `os_release` says it, with tries counted, and that entry
/// under that name (roadmap M8.32) -- so that the step refuses before it reaches the TPM, and the
/// machine's own variables and ESP are never touched. Nor are its TPM and
/// what the minimum's units left: `/dev/null` bound over `tpm`, a `tmpfs`
/// over `floor`, so that a step that went on reaches neither, and fails on
/// the TPM it does not find. Says the first step that went on, with what it
/// said. Under `timeout`.
fn raise_proves_marked_asked(
    (program, mount): (&str, &str),
    os_release: &str,
    (vars, esp): (&str, &str),
    (tpm, floor): (&str, &str),
) -> Vec<String> {
    let variable = atomos_uefi_variables::Variable::LOADER_BOOT_COUNT_PATH.file_name();
    let script = format!(
        "{{ . {os_release} && [ -n \"$IMAGE_VERSION\" ]; }} || \
         {{ echo \"{os_release} names no IMAGE_VERSION\"; exit 1; }}; \
         name=\"atomos_${{IMAGE_VERSION}}+1-2.conf\"; \
         {mount} -t tmpfs -o mode=0755 atomos-claim {vars} && \
         {mount} -t tmpfs -o mode=0755 atomos-claim {esp} || \
         {{ echo 'a boot on trial could not be stood in for'; exit 1; }}; \
         {mount} --bind /dev/null {tpm} && \
         {mount} -t tmpfs -o mode=0755 atomos-claim {floor} || \
         {{ echo \"{tpm} and {floor} could not be kept from the steps\"; exit 1; }}; \
         mkdir -p {esp}/loader/entries && : > \"{esp}/loader/entries/$name\" || \
         {{ echo \"the entry $name could not be stood in for on {esp}\"; exit 1; }}; \
         counted=\"\\\\loader\\\\entries\\\\$name\"; \
         {{ printf '\\x07\\x00\\x00\\x00'; \
         for ((at = 0; at < ${{#counted}}; at++)); do printf '%s\\x00' \"${{counted:at:1}}\"; done; \
         printf '\\x00\\x00'; }} > {vars}/{variable} || \
         {{ echo 'the variable {variable} could not be stood in for'; exit 1; }}; \
         for step in record raise; do \
         case $step in record) unwritten='the record is not written';; \
         *) unwritten='the minimum is not raised';; esac; \
         said=$({program} floor $step 2>&1); status=$?; \
         [ \"$status\" = 1 ] && [[ $said == *\"$unwritten\"* ]] || \
         {{ echo \"atomos-update floor $step, on a boot on trial, ended $status, saying: \
         $(printf %s \"$said\" | head -c 300 | tr '\\n' ' '): it does not refuse where its \
         condition was taken as passed\"; exit 1; }}; done"
    );
    vec![
        "timeout".to_owned(),
        "60".to_owned(),
        "unshare".to_owned(),
        "-m".to_owned(),
        "--propagation".to_owned(),
        "private".to_owned(),
        "bash".to_owned(),
        "-c".to_owned(),
        script,
    ]
}

/// A claim of this module as every machine claims it, but for where it is
/// declared: its identifier, breaker and check, worked out once for the
/// program and copied into each machine's claim ([`Same::claimed`]).
struct Same {
    /// The claim's identifier.
    id: &'static str,
    /// What breaks it.
    breaker: Breaker,
    /// What it asks of the machine.
    check: Check,
}

impl Same {
    /// The claim, declared at `origin`.
    fn claimed(&self, origin: Origin) -> Expectation {
        Expectation {
            breaker: self.breaker.clone(),
            id: self.id.to_owned(),
            level: Level::Two,
            origin,
            check: self.check.clone(),
        }
    }
}

/// `updates:raise_proves_marked` ([`raise_proves_marked`]), worked out once.
static RAISE_PROVES_MARKED: LazyLock<Same> = LazyLock::new(|| Same {
    id: "updates:raise_proves_marked",
    breaker: Breaker::Commands {
        breaks: format!("mount --bind /usr/bin/true {PROGRAM}"),
        mends: format!("umount {PROGRAM}"),
        outcome: atomos_test_answer::Outcome::Otherwise,
    },
    check: Check::CommandSucceeds {
        argv: command(raise_proves_marked_asked(
            (PROGRAM, "mount"),
            "/usr/lib/os-release",
            (atomos_uefi_variables::EFIVARS, "/efi"),
            ("/dev/tpmrm0", atomos_image::floor::DIRECTORY),
        )),
    },
});

/// The claim `updates:raise_proves_marked` ([`raise_proves_marked_asked`]):
/// broken by the updater bound over by a program that ends well whatever
/// it is asked -- a step that goes on without reading the assessment.
pub(super) fn raise_proves_marked(origin: Origin) -> Expectation {
    RAISE_PROVES_MARKED.claimed(origin)
}

/// Where the breaker of `updates:floor_passed` keeps the pass it took away.
const PASS_KEPT: &str = "/run/atomos-broken-floor-pass";

/// The command that holds where `boot-complete.target` asserts the pass of
/// the check of the minimum, `pass` (`AssertPathExists=`, roadmap M9.101),
/// and the pass is there, naming the version that runs as `os_release`
/// says it, exactly where [`FLOOR`] passed -- active -- and missing
/// exactly where it failed: the target reached on the check's own verdict,
/// never on its unit's state, which systemd 257 may give while the check
/// still runs. Asked again until it holds, or the unit settled -- active or
/// failed -- with no process left in its control group under `cgroups`
/// (`ControlGroup=`), or the unit's own timeout passed ([`waited_at_most`],
/// `seconds`), and once more after; then it says what it found. Under
/// `timeout`, ten seconds past its wait.
fn floor_passed_asked(pass: &str, os_release: &str, cgroups: &str, seconds: u32) -> Vec<String> {
    let script = format!(
        "pass={pass}; \
         {{ . {os_release} && [ -n \"$IMAGE_VERSION\" ]; }} || \
         {{ echo \"{os_release} names no IMAGE_VERSION\"; exit 1; }}; \
         systemctl cat boot-complete.target 2>/dev/null | grep -qxF \"AssertPathExists=$pass\" || \
         {{ echo \"boot-complete.target asserts no pass of {FLOOR}: the version that runs is \
         marked good on the check's unit's state, which may come before its verdict\"; exit 1; }}; \
         {waits}\
         while :; do \
         case \"$(systemctl show -P ActiveState {FLOOR} 2>/dev/null)\" in \
         active) passed=1;; failed) passed=0;; *) passed=;; esac; \
         left=0; [ \"$(cat \"$pass\" 2>/dev/null)\" = \"$IMAGE_VERSION\" ] && left=1; \
         [ -n \"$passed\" ] && [ \"$passed\" = \"$left\" ] && exit 0; \
         group=$(systemctl show -P ControlGroup {FLOOR} 2>/dev/null); \
         [ -n \"$passed\" ] && {{ [ -z \"$group\" ] || \
         [ -z \"$(cat \"{cgroups}$group/cgroup.procs\" 2>/dev/null)\" ]; }} && break; \
         [ -z \"$past\" ] || break; \
         sleep 1; {WAITED}done; \
         echo \"{FLOOR} is $(systemctl show -P ActiveState {FLOOR} 2>&1) \
         ($(systemctl show -P Result {FLOOR} 2>&1)), and its pass $pass $([ -e \"$pass\" ] && \
         echo \"names $(head -c 64 \"$pass\" | tr -d '\\n'), while $IMAGE_VERSION runs\" || \
         echo 'is not there'): a pass is left by the check's passing verdict alone\"; exit 1",
        waits = waited_at_most(seconds),
    );
    vec![
        "timeout".to_owned(),
        (seconds + 10).to_string(),
        "bash".to_owned(),
        "-c".to_owned(),
        script,
    ]
}

/// `updates:floor_passed` ([`floor_passed`]), worked out once.
static FLOOR_PASSED: LazyLock<Same> = LazyLock::new(|| {
    let pass = atomos_image::floor::PASS;
    Same {
        id: "updates:floor_passed",
        breaker: Breaker::Commands {
            breaks: format!("mv {pass} {PASS_KEPT}"),
            mends: format!("mv {PASS_KEPT} {pass}"),
            outcome: atomos_test_answer::Outcome::Otherwise,
        },
        check: Check::CommandSucceeds {
            // The check's own timeout, and half a minute for the claim to
            // read once more after it.
            argv: command(floor_passed_asked(
                pass,
                "/usr/lib/os-release",
                "/sys/fs/cgroup",
                FLOOR_TIMEOUT + 30,
            )),
        },
    }
});

/// The claim `updates:floor_passed` ([`floor_passed_asked`]): broken by
/// the pass taken away -- a check that never left it, the target then
/// never reached -- and mended by it put back.
pub(super) fn floor_passed(origin: Origin) -> Expectation {
    FLOOR_PASSED.claimed(origin)
}

/// The command that holds where the trial's start again is started by the
/// reason [`FALLBACK`] leaves, never by its unit's state (roadmap M9.103):
/// the fallback starts nothing by its success (no `OnSuccess=`) and stays
/// active once it ran (`RemainAfterExit=yes`), so that systemd 257 counting
/// `atomos-update trial` as done early neither stops it before its reason
/// nor starts the reboot by it; the path unit `path` watches the reason,
/// [`TRIAL_REASON`] (`PathExists=`), and is active; the target it reaches,
/// [`TRIAL_RESTART`], is not reached while no reason, `reason`, is there --
/// what the
/// successor does when its result is missing: nothing; and it wants
/// [`REBOOT`] or [`ADMISSION`]. Says the first that does not hold. (A reason
/// a writer's later run took away, its target reached before, would read as
/// reached without one; a writer's run is followed by the machine's start
/// again, which clears both.)
fn trial_restarts_by_its_reason_asked(path: &str, reason: &str) -> String {
    format!(
        "on=$(systemctl show -P OnSuccess {FALLBACK} 2>/dev/null); \
         [ -z \"$on\" ] || {{ echo \"{FALLBACK} starts $on by its success, which systemd 257 may \
         count before the trial left its reason\"; exit 1; }}; \
         stays=$(systemctl show -P RemainAfterExit {FALLBACK} 2>/dev/null); \
         [ \"$stays\" = yes ] || {{ echo \"{FALLBACK} does not stay active once it ran \
         (RemainAfterExit=$stays): counted done early, it is stopped and the trial killed before \
         its reason\"; exit 1; }}; \
         systemctl cat {path} 2>/dev/null | grep -qxF 'PathExists={TRIAL_REASON}' || \
         {{ echo \"{path} does not watch {TRIAL_REASON}: the trial's reason starts nothing\"; \
         exit 1; }}; \
         state=$(systemctl show -P ActiveState {path} 2>/dev/null); \
         [ \"$state\" = active ] || {{ echo \"{path} is $state: the trial's reason starts \
         nothing\"; exit 1; }}; \
         reached=$(systemctl show -P ActiveState {TRIAL_RESTART} 2>/dev/null); \
         [ -e {reason} ] || [ \"$reached\" = inactive ] || {{ echo \"{TRIAL_RESTART} is \
         $reached while {reason} is not there: the machine is started again with no reason \
         of the trial's\"; exit 1; }}; \
         case \" $(systemctl show -P Wants {TRIAL_RESTART} 2>/dev/null) \" in \
         *\" {REBOOT} \"*|*\" {ADMISSION} \"*) ;; \
         *) echo \"{TRIAL_RESTART} wants neither {REBOOT} nor {ADMISSION}: the trial's reason \
         starts the machine nowhere again\"; exit 1;; esac"
    )
}

/// The claim `updates:trial_restarts_by_its_reason`
/// ([`trial_restarts_by_its_reason_asked`]): broken by the path unit made
/// to watch `/run` beside the reason, and started again -- a target reached
/// with no reason there, which the lines `systemctl cat` shows still hold;
/// the reboot and the admission it wants are skipped by their own condition,
/// no reason being in [`crate::schema::update::RESTART`]. Mended by the
/// drop-in taken away and the target stopped, which the path unit then
/// looks at the reason again for.
pub(super) fn trial_restarts_by_its_reason(origin: Origin) -> Expectation {
    TRIAL_RESTARTS_BY_ITS_REASON.claimed(origin)
}

/// `updates:trial_restarts_by_its_reason`
/// ([`trial_restarts_by_its_reason`]), worked out once.
static TRIAL_RESTARTS_BY_ITS_REASON: LazyLock<Same> = LazyLock::new(|| {
    let path = format!("{}.path", TRIAL_RESTART.trim_end_matches(".target"));
    Same {
        id: "updates:trial_restarts_by_its_reason",
        breaker: super::super::dropped_in_sections(
            &path,
            &[(super::super::Section::Path, "PathExists=/run\n")],
            Some((
                &format!("systemctl restart {path}"),
                &format!("systemctl stop {TRIAL_RESTART}"),
            )),
        ),
        check: Check::CommandSucceeds {
            argv: Argv::new(
                "timeout".to_owned(),
                vec![
                    "30".to_owned(),
                    "bash".to_owned(),
                    "-c".to_owned(),
                    trial_restarts_by_its_reason_asked(&path, TRIAL_REASON),
                ],
            ),
        },
    }
});

/// `words` as a claim's argument vector: its first word the program, the
/// rest its arguments.
fn command(words: Vec<String>) -> Argv {
    let mut words = words.into_iter();
    let program = words.next().unwrap_or_default();
    Argv::new(program, words.collect())
}

#[cfg(test)]
mod tests {
    use super::super::tests::first_on_the_path;
    use super::{
        floor_passed_asked, raise_proves_marked_asked, trial_restarts_by_its_reason_asked,
    };
    use crate::schema::update::{FALLBACK, FLOOR, TRIAL_RESTART};

    /// What the claim `updates:floor_passed` says where
    /// `boot-complete.target` asserts the pass (`asserted`), the check of
    /// the minimum is `floor` -- `active`, `failed` or `activating` -- a
    /// process of it still `running` in its control group, and the pass
    /// holds `left`, none where it is not there: whether it held, and what
    /// it said. Its systemd and control groups are stand-ins (CONTRIBUTING
    /// §7).
    fn passed_asked(
        asserted: bool,
        floor: &str,
        running: bool,
        left: Option<&str>,
    ) -> (bool, String) {
        const RUNNING: &str = "20261201t0800z";
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let pass = directory.path().join("held");
        let os_release = directory.path().join("os-release");
        std::fs::write(&os_release, format!("IMAGE_VERSION={RUNNING}\n")).expect("written");
        if let Some(left) = left {
            std::fs::write(&pass, format!("{left}\n")).expect("left");
        }
        let cgroups = directory.path().join("cgroup");
        let group = cgroups.join("system.slice").join(FLOOR);
        std::fs::create_dir_all(&group).expect("made");
        std::fs::write(
            group.join("cgroup.procs"),
            if running { "4242\n" } else { "" },
        )
        .expect("written");
        let assertion = if asserted {
            format!("AssertPathExists={}", pass.display())
        } else {
            "Description=Boot Completion Check".to_owned()
        };
        atomos_testkit::executable::write(
            directory.path().join("systemctl"),
            format!(
                "#!/bin/sh\ncase \"$*\" in\n\
                 'cat boot-complete.target') printf '[Unit]\\n{assertion}\\n';;\n\
                 'show -P ActiveState {FLOOR}') echo {floor};;\n\
                 'show -P Result {FLOOR}') echo success;;\n\
                 'show -P ControlGroup {FLOOR}') echo /system.slice/{FLOOR};;\n\
                 *) exit 1;;\nesac\n"
            ),
            0o755,
        );
        let out = atomos_testkit::run::pinned("bash")
            .args(
                &floor_passed_asked(
                    &pass.display().to_string(),
                    &os_release.display().to_string(),
                    &cgroups.display().to_string(),
                    1,
                )[3..],
            )
            .env("PATH", first_on_the_path(directory.path()))
            .output()
            .expect("bash runs");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    /// Requirement: roadmap M9.101 -- the claim holds where the target
    /// asserts the check's pass and the pass is there exactly where the
    /// check passed, naming the version that runs; it fails, saying what it
    /// found, where the target asserts none, where a check that passed left
    /// none or one of another version, and where a check that failed left
    /// one, and where the check is not settled within its wait -- its unit
    /// not yet active, or active while its process still runs, as systemd
    /// 257 may count it done early. Technique: decision table over the
    /// assertion, the check's state, its process and the pass. Oracle:
    /// systemd.unit(5) (`AssertPathExists=`), and the check's own rule
    /// (`atomos_update::program`'s `floor check`: a pass on a passing
    /// verdict alone).
    #[test]
    #[ignore = "an oracle: needs the pinned bash, and the mechanism stage runs it"]
    fn the_floor_pass_claim_holds_there_exactly_where_its_check_passed() {
        const RUNNING: &str = "20261201t0800z";
        for running in [false, true] {
            assert_eq!(
                passed_asked(true, "active", running, Some(RUNNING)),
                (true, String::new())
            );
        }
        assert_eq!(
            passed_asked(true, "failed", false, None),
            (true, String::new())
        );
        for (asserted, floor, running, left, says) in [
            (false, "active", false, Some(RUNNING), "asserts no pass of"),
            (true, "active", false, None, "is not there"),
            (
                true,
                "active",
                true,
                None,
                "is active (success), and its pass",
            ),
            (
                true,
                "active",
                false,
                Some("20251231t0000z"),
                "names 20251231t0000z, while",
            ),
            (
                true,
                "failed",
                false,
                Some(RUNNING),
                "is failed (success), and its pass",
            ),
            (true, "activating", true, None, "is activating"),
        ] {
            let (held, said) = passed_asked(asserted, floor, running, left);
            assert!(!held, "{asserted} {floor} {running} {left:?}");
            assert!(
                said.contains(says),
                "{asserted} {floor} {running} {left:?}: {said}"
            );
        }
    }

    /// What the claim `updates:raise_proves_marked` says where the updater,
    /// a stand-in, ends `status` saying `said` -- `{unwritten}` the step's
    /// own words of what it did not write -- wherever the boot on trial the
    /// claim stands in for is there as the program reads it (the variable,
    /// byte for byte, and the image it names), and ends 0 saying nothing
    /// otherwise: whether it held, and what it said. `mount` is a stand-in
    /// too, which mounts nothing (CONTRIBUTING §7).
    #[expect(
        clippy::disallowed_macros,
        reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
    )]
    fn marked_asked(status: u8, said: &str) -> (bool, String) {
        const RUNNING: &str = "20261201t0800z";
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let os_release = at.join("os-release");
        std::fs::write(&os_release, format!("IMAGE_VERSION={RUNNING}\n")).expect("written");
        let (vars, esp) = (at.join("efivars"), at.join("esp"));
        for made in [&vars, &esp] {
            std::fs::create_dir(made).expect("made");
        }
        let mut variable = vec![7, 0, 0, 0];
        for unit in format!("\\loader\\entries\\atomos_{RUNNING}+1-2.conf").encode_utf16() {
            variable.extend(unit.to_le_bytes());
        }
        variable.extend([0, 0]);
        std::fs::write(at.join("expected"), variable).expect("written");
        // Mounts nothing: the test's directories stand for the file
        // systems the claim mounts, and the oracle's namespace lets no
        // mount through.
        let mount = at.join("mount-stand-in");
        atomos_testkit::executable::write(&mount, "#!/bin/sh\nexit 0\n", 0o755);
        let program = at.join("atomos-update");
        atomos_testkit::executable::write(
            &program,
            format!(
                "#!/bin/sh\n\
                 case \"$2\" in record) unwritten='the record is not written';; \
                 *) unwritten='the minimum is not raised';; esac\n\
                 cmp -s '{vars}/LoaderBootCountPath-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f' \
                 '{expected}' && [ -e '{esp}/loader/entries/atomos_{RUNNING}+1-2.conf' ] || exit 0\n\
                 echo \"{said}\" >&2\nexit {status}\n",
                vars = vars.display(),
                esp = esp.display(),
                expected = at.join("expected").display(),
            ),
            0o755,
        );
        let path = |place: &std::path::Path| place.display().to_string();
        let out = atomos_testkit::run::pinned("bash")
            .args(
                &raise_proves_marked_asked(
                    (&path(&program), &path(&mount)),
                    &path(&os_release),
                    (&path(&vars), &path(&esp)),
                    (&path(&at.join("tpmrm0")), &path(&at.join("floor"))),
                )[7..],
            )
            .env("PATH", first_on_the_path(at))
            .output()
            .expect("bash runs");
        // What the shell said of itself, shown where an assertion fails.
        eprintln!("{}", String::from_utf8_lossy(&out.stderr));
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    /// Requirement: roadmap M9.100 -- the claim holds where each step of
    /// the raise, on the boot on trial the claim stands in for -- the
    /// firmware's variable as systemd-boot leaves it, UTF-16 behind its
    /// attributes, and the image it names on the ESP -- ends 1 saying what
    /// it did not write; it fails, naming the step and what it said, where
    /// a step goes on (0), ends otherwise, or says something else. Technique:
    /// decision table over the stand-in updater's end and words. Oracle:
    /// the Boot Loader Interface (`LoaderBootCountPath`), efivarfs (four
    /// bytes of attributes before the value), and the program's own
    /// refusals (`atomos_update::program`'s `unmarked_said`).
    #[test]
    #[ignore = "an oracle: needs the pinned bash, and the mechanism stage runs it"]
    fn the_raise_marked_claim_holds_where_each_step_refuses_a_boot_on_trial() {
        let refused = "the version that runs is on trial, so $unwritten: the condition was passed";
        assert_eq!(marked_asked(1, refused), (true, String::new()));
        for (status, said, says) in [
            (
                0,
                refused,
                "atomos-update floor record, on a boot on trial, ended 0",
            ),
            (2, refused, "ended 2"),
            (1, "the TPM is busy", "ended 1, saying: the TPM is busy"),
        ] {
            let (held, out) = marked_asked(status, said);
            assert!(!held, "{status} {said}");
            assert!(out.contains(says), "{out}");
        }
    }

    /// What the claim `updates:trial_restarts_by_its_reason` says where the
    /// fallback starts `on_success` by its success and stays active as
    /// `stays` says, the path unit watches `watched` and is `state`, and the
    /// target wants `wants` and is `reached`, the trial's reason left or not
    /// (`reason_left`): whether it held, and what it said. Its systemd is a
    /// stand-in (CONTRIBUTING §7).
    fn restart_asked(
        on_success: &str,
        stays: &str,
        watched: &str,
        state: &str,
        wants: &str,
        (reached, reason_left): (&str, bool),
    ) -> (bool, String) {
        let path = "atomos-update-trial-restart.path";
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let reason = directory.path().join("trial");
        if reason_left {
            std::fs::write(&reason, "left\n").expect("left");
        }
        atomos_testkit::executable::write(
            directory.path().join("systemctl"),
            format!(
                "#!/bin/sh\ncase \"$*\" in\n\
                 'show -P OnSuccess {FALLBACK}') echo '{on_success}';;\n\
                 'show -P RemainAfterExit {FALLBACK}') echo {stays};;\n\
                 'cat {path}') printf '[Path]\\nPathExists={watched}\\n';;\n\
                 'show -P ActiveState {path}') echo {state};;\n\
                 'show -P Wants {TRIAL_RESTART}') echo '{wants}';;\n\
                 'show -P ActiveState {TRIAL_RESTART}') echo {reached};;\n\
                 *) exit 1;;\nesac\n"
            ),
            0o755,
        );
        let out = atomos_testkit::run::pinned("bash")
            .args([
                "-c",
                &trial_restarts_by_its_reason_asked(path, &reason.display().to_string()),
            ])
            .env("PATH", first_on_the_path(directory.path()))
            .output()
            .expect("bash runs");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    /// Requirement: roadmap M9.103 -- the claim holds where the fallback
    /// starts nothing by its success, stays active once it ran, and the
    /// trial's reason, watched by an active path unit, reaches a target
    /// that wants the reboot or the admission, and that is not reached
    /// while no reason is there; it fails, saying which, wherever one of
    /// them does not hold. Technique: decision table, each
    /// condition broken alone. Oracle: systemd.unit(5) (`OnSuccess=`),
    /// systemd.service(5) (`RemainAfterExit=`), systemd.path(5)
    /// (`PathExists=`).
    #[test]
    #[ignore = "an oracle: needs the pinned bash, and the mechanism stage runs it"]
    fn the_trial_restart_claim_holds_where_the_reason_alone_starts_the_machine_again() {
        let reason = "/run/atomos-update-restart/trial";
        let reboot = "atomos-update-reboot.service";
        let admission = "atomos-update-admission.service";
        let unreached = ("inactive", false);
        for wants in [reboot, admission] {
            assert_eq!(
                restart_asked("", "yes", reason, "active", wants, unreached),
                (true, String::new())
            );
        }
        // The target reached by a reason there: as it should be.
        assert_eq!(
            restart_asked("", "yes", reason, "active", reboot, ("active", true)),
            (true, String::new())
        );
        // Reached with no reason there -- a path unit that watches more
        // than the reason: the machine started again for nothing.
        let (held, said) = restart_asked("", "yes", reason, "active", reboot, ("active", false));
        assert!(!held, "{said}");
        assert!(
            said.contains("atomos-update-trial-restart.target is active while"),
            "{said}"
        );
        for (on_success, stays, watched, state, wants, says) in [
            (
                reboot,
                "yes",
                reason,
                "active",
                reboot,
                "starts atomos-update-reboot.service by its success",
            ),
            (
                "",
                "no",
                reason,
                "active",
                reboot,
                "does not stay active once it ran (RemainAfterExit=no)",
            ),
            (
                "",
                "yes",
                "/run/atomos-update-restart",
                "active",
                reboot,
                "does not watch",
            ),
            (
                "",
                "yes",
                reason,
                "inactive",
                reboot,
                "is inactive: the trial's reason starts nothing",
            ),
            ("", "yes", reason, "active", "", "wants neither"),
            (
                "",
                "yes",
                reason,
                "active",
                "atomos-update-reboot.service-x",
                "wants neither",
            ),
        ] {
            let (held, said) = restart_asked(on_success, stays, watched, state, wants, unreached);
            assert!(!held, "{on_success} {stays} {watched} {state} {wants}");
            assert!(said.contains(says), "{said}");
        }
    }
}
