// SPDX-License-Identifier: Apache-2.0

//! The claim of the updater's wait for the clock (decisions 0078, 0098 and
//! 0207):
//!
//! - `updates:clock_wait_unprivileged`, on a machine an administrator signs
//!   versions for whose clock something can set: while the raise of the
//!   minimum waits for the clock to be set, no process of any unit of the
//!   updater's holds a capability -- permitted, in effect or ambient -- as
//!   `/proc/<pid>/status` says of each process in the units' own groups.
//!   The wait is made to happen first: the clock's keeper cut off from
//!   every source it could synchronise by -- no address, and on a virtual
//!   machine no device, the hypervisor's clock among them, set on it for
//!   the moment (`systemctl set-property --runtime`) -- and started again,
//!   so that its interface says the clock is not synchronised, as at a
//!   boot before the first answer (decision 0207, D-20261224-1329-4); the
//!   keeper is not stopped, as its socket would start it again at the
//!   wait's first question; the raise started again -- a oneshot that ran
//!   at the boot and stays active once it ran, so restarted, its version
//!   marked good, as `updates:blessed` holds before -- and its condition
//!   that waits, `atomos-update floor clocked`, the updater asking the time
//!   service itself (D-20261224-1329-4), found among its processes by its
//!   command line -- the condition before it, `atomos-update marked-good`,
//!   is the same program. A claim that
//!   found no wait says so and holds nothing. The keeper given its sources
//!   back afterwards, whatever it found -- the two settings' files taken
//!   away by name -- and started again; where its interface said the clock
//!   was synchronised as the claim began, the clock waited for until it is
//!   synchronised again, and the raise, which then does what it did at the
//!   boot again -- the record and the counter already at the day, nothing
//!   counted -- a minute at most. Where it was not then -- nothing the
//!   machine reached had set it, two minutes after `updates:units` began to
//!   wait for it -- neither is waited for: the keeper sets it no sooner for
//!   the wait, and the raise, which waits five minutes for it, would not end
//!   within the minute (three minutes of every round of such a machine,
//!   measured 2026-12-24). Broken by the wait run
//!   outside the unit's sandbox again (`+`), as the raise's ran until
//!   2026-12-23 -- holding every capability, `CAP_BPF` and `CAP_SYS_ADMIN`
//!   among them, for up to five minutes at each boot, which
//!   `ingress:privilege_unheld` caught; the minimum's check asks the same
//!   way, by the same program inside the same sandbox, and only where its
//!   verdict needs the clock (decision 0078, as amended 2026-12-26), which
//!   the units' own tests and the program's hold.
//!
//! Where nothing the machine reaches can set its clock, the time service
//! says so at its first answer and nothing waits, so there is no wait to
//! look at: the units' own tests hold their confinement there, as
//! everywhere.

use super::{Check, Expectation, Level, Origin};
use crate::schema::Config;
use crate::schema::update::{PROGRAM, RAISE};

/// What the name of every unit of the updater's begins with, its
/// templates' instances among them: each is asked of systemd by it, and
/// its processes are read in the control group systemd says it has --
/// under whatever slice its layer puts it (decision 0152).
const UPDATER: &str = "atomos-update";

/// How long the claim waits for the raise to begin its wait, in seconds:
/// its condition before it, `atomos-update marked-good`, a moment.
const PATIENCE: u32 = 30;

/// How long the claim waits, at its end, for the raise to end once the
/// clock is set again, in seconds.
const ENDED: u32 = 60;

/// How long the claim may take, in seconds: the wait looked for, the clock
/// waited for again afterwards where it was set as the claim began, two
/// minutes at most, the raise's end, and half a minute.
const BOUND: u32 = PATIENCE + 120 + ENDED + 30;

/// The raise's condition that waits for the clock: the updater asking the
/// time service itself (D-20261224-1329-4).
const WAITING: [&str; 2] = ["floor", "clocked"];

/// The program that waits, as the kernel names its process: the updater's
/// ([`PROGRAM`]), its directory left off.
fn waiting_program() -> &'static str {
    PROGRAM.rsplit('/').next().unwrap_or(PROGRAM)
}

/// The wait's command line as `/proc/<pid>/cmdline` gives it, each NUL a
/// space: the program and [`WAITING`], each word ended.
fn waiting_command_line() -> String {
    format!("{PROGRAM} {} ", WAITING.join(" "))
}

/// What `updates:clock_wait_unprivileged` asks, by `bash`: whether the
/// kernel says the clock is set; `keeper` stopped -- started again at the
/// end, however the script ends, and where the clock was set, the clock
/// waited for and the raise's end for [`ENDED`] seconds -- and the clock
/// marked unsynchronised by the test daemon, never stepped, until the
/// kernel says it is not set; the raise restarted, as it stays active once
/// it ran;
/// its wait found among its processes; and then every
/// process of every unit of the updater's -- its services and its
/// templates' instances -- held to no capability, each one that holds one
/// said by its unit, its number and its sets. The wait looked for
/// `patience` seconds at most ([`PATIENCE`]).
fn script(keeper: &str, patience: u32) -> String {
    let program = waiting_program();
    let waiting = waiting_command_line();
    let once = crate::schema::time::waited(0);
    let again = crate::schema::time::waited(120);
    let not_yet = crate::schema::time::NOT_YET;
    let testd = crate::expectations::reading::TESTD;
    format!(
        "{once} >/dev/null 2>&1; was=$?; \
         trap '{{ systemctl start {keeper}; [ $was != 0 ] || {{ {again}; i=0; \
         while [ $i -lt {ENDED} ] && \
         [ \"$(systemctl show -P ActiveState {RAISE})\" = activating ]; do sleep 1; \
         i=$((i + 1)); done; }}; }} >/dev/null 2>&1' EXIT; \
         systemctl stop {keeper} || {{ echo '{keeper} would not stop'; exit 1; }}; \
         {testd} mark-unsynchronised 2>&1 || \
         {{ echo 'the clock would not be marked unsynchronised'; exit 1; }}; \
         {once} >/dev/null 2>&1; said=$?; [ $said = {not_yet} ] || \
         {{ echo \"the kernel still says the clock is set, or would not say ($said)\"; \
         exit 1; }}; \
         systemctl restart --no-block {RAISE} || exit 1; \
         i=0; waiting=; while [ -z \"$waiting\" ]; do \
         group=$(systemctl show -P ControlGroup {RAISE}); \
         for pid in $(cat \"/sys/fs/cgroup$group/cgroup.procs\" 2>/dev/null); do \
         [ \"$(tr '\\0' ' ' </proc/$pid/cmdline 2>/dev/null)\" != '{waiting}' ] || \
         waiting=$pid; done; \
         [ -n \"$waiting\" ] || [ $i -lt {patience} ] || \
         {{ echo \"the clock is not set, and {RAISE} does not wait for it (its group \
         ${{group:-none}})\"; exit 1; }}; \
         [ -n \"$waiting\" ] || sleep 1; i=$((i + 1)); done; \
         units=$(systemctl list-units --all --plain --no-legend --type=service \
         '{UPDATER}*' | cut -d' ' -f1) || {{ echo \"the updater's units could not be \
         listed\"; exit 1; }}; \
         held=; for unit in $units; do group=$(systemctl show -P ControlGroup \"$unit\"); \
         procs=\"/sys/fs/cgroup$group/cgroup.procs\"; \
         [ -n \"$group\" ] && [ -e \"$procs\" ] || continue; \
         for pid in $(cat \"$procs\"); do \
         sets=$(awk '/^Cap(Prm|Eff|Amb):/ {{ printf \"%s %s \", $1, $2 }}' /proc/$pid/status \
         2>/dev/null); \
         [ -z \"$(awk '/^Cap(Prm|Eff|Amb):/ {{ print $2 }}' /proc/$pid/status 2>/dev/null | \
         tr -d '0\\n')\" ] || \
         held=\"$held; $unit ($pid, $(cat /proc/$pid/comm 2>/dev/null)): $sets\"; \
         done; done; \
         [ -z \"$held\" ] || {{ echo \"while {RAISE} waits for the clock (its {program}, \
         $waiting), processes of the updater's units hold capabilities$held\"; exit 1; }}"
    )
}

/// The claim `updates:clock_wait_unprivileged` ([`script`]), on a machine
/// whose clock something can set, under a timeout the daemon waits out:
/// broken by a drop-in that makes the raise's one condition its wait for
/// the clock run outside the unit's sandbox (`+`), as the wait ran until
/// 2026-12-23.
pub(super) fn unprivileged(config: &Config, origin: Origin) -> Option<Expectation> {
    if !crate::schema::time::settable(config) {
        return None;
    }
    Some(Expectation {
        breaker: crate::expectations::dropped_in(
            RAISE,
            crate::expectations::Section::Service,
            &format!(
                "ExecCondition=\nExecCondition=+{PROGRAM} {}\n",
                WAITING.join(" ")
            ),
        ),
        id: "updates:clock_wait_unprivileged".to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "timeout".to_owned(),
                BOUND.to_string(),
                "bash".to_owned(),
                "-c".to_owned(),
                script(crate::schema::time::SYNCHRONISER_UNIT, PATIENCE),
            ],
        },
    })
}

#[cfg(test)]
mod tests {
    //! The claim run by `bash` against stand-ins for what it asks -- the
    //! clock's keeper, the test daemon's mark of the clock, systemd and the
    //! kernel's view of the units' processes -- in a directory of the
    //! test's own (technique:
    //! state transitions of the clock and of the unit's wait, and
    //! equivalence partitioning over the processes' capability sets;
    //! oracle: the claim's exit status and what it says).

    use std::fmt::Write as _;
    use std::path::Path;

    use super::{PROGRAM, script, waiting_command_line, waiting_program};

    /// A process of a unit's, as the stand-in systemd and kernel list it:
    /// its unit, the control group systemd says the unit has, its number,
    /// its program, its command line's words and its capability sets.
    struct Process<'a> {
        unit: &'a str,
        group: &'a str,
        pid: u32,
        comm: &'a str,
        cmdline: &'a str,
        sets: [&'a str; 3],
    }

    /// The raise's wait for the clock, as its condition runs it.
    const WAITS: &str = "/usr/lib/atomos/atomos-update floor clocked";

    /// No capability at all, in each of the three sets the claim reads.
    const NONE: [&str; 3] = ["0000000000000000"; 3];

    /// Every capability, as a command run with `+` holds them.
    const EVERY: [&str; 3] = ["000001ffffffffff", "000001ffffffffff", "0000000000000000"];

    /// The claim's script with every absolute path it reads under `root`:
    /// the time service's program, the test daemon, the units' groups and
    /// the processes.
    fn rooted(root: &Path) -> String {
        let at = root.display();
        script("atomos-time.service", 2)
            .replace(
                crate::schema::time::PROGRAM,
                &format!("{at}/bin/atomos-time"),
            )
            .replace(
                crate::expectations::reading::TESTD,
                &format!("{at}/bin/atomos-testd"),
            )
            .replace("/sys/fs/cgroup", &format!("{at}/sys/fs/cgroup"))
            .replace("/proc/", &format!("{at}/proc/"))
    }

    /// What the claim says and how it ends, run with the clock set until
    /// the test daemon's `mark` is taken, set again once the keeper starts,
    /// and the raise's processes and the others `processes` once it is
    /// started -- none where `waits` is false. And whether the keeper was
    /// started again at the end. The claim is run by the image's `bash`,
    /// with the image's tools, Debian's pinned (decision 0077); the keeper,
    /// `systemctl` and the processes are the test's own stand-ins, first on
    /// its `PATH`.
    fn asked(mark: Mark, waits: bool, processes: &[Process<'_>]) -> (bool, String, bool) {
        let (held, said, kept, _) = asked_from(Clock::Set, mark, waits, processes);
        (held, said, kept)
    }

    /// What comes of the test daemon's mark of the clock as unsynchronised.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Mark {
        /// The kernel takes it: the clock is not set from then.
        Taken,
        /// The daemon ends well, and the kernel still says the clock is
        /// set.
        Ignored,
        /// The kernel refuses it, which the daemon says and fails on.
        Refused,
    }

    /// What the stand-in daemon says where its mark is refused, as the
    /// daemon says the kernel's `EPERM`.
    const REFUSED: &str = "mark-unsynchronised: the clock could not be marked unsynchronised: \
                           Operation not permitted (os error 1)";

    /// The kernel's word on the clock as the claim begins.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Clock {
        Set,
        NotSet,
    }

    /// [`asked`], the clock `first` as the claim begins; and what the claim
    /// asked of the time service, the test daemon and systemd's units'
    /// states, in its order: `wait <seconds>`, `mark-unsynchronised`,
    /// `show <unit>`.
    fn asked_from(
        first: Clock,
        mark: Mark,
        waits: bool,
        processes: &[Process<'_>],
    ) -> (bool, String, bool, Vec<String>) {
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path();
        let bin = at.join("bin");
        std::fs::create_dir_all(&bin).expect("bin");
        let unset = at.join("unset");
        let kept = at.join("kept");
        let waited = at.join("asked");
        if first == Clock::NotSet {
            std::fs::write(&unset, "").expect("the clock not set");
        }
        atomos_testkit::executable::write(
            bin.join("atomos-time"),
            format!(
                "#!/bin/sh\necho \"wait $2\" >>{waited}\n[ ! -e {unset} ] || exit 3\nexit 0\n",
                unset = unset.display(),
                waited = waited.display()
            ),
            0o755,
        );
        // The test daemon's mark: what it was asked, and as `mark` says,
        // the clock not set from then, nothing, or the kernel's refusal.
        atomos_testkit::executable::write(
            bin.join("atomos-testd"),
            format!(
                "#!/bin/sh\necho \"$*\" >>{waited}\n{}\n",
                match mark {
                    Mark::Taken => format!(": >{}", unset.display()),
                    Mark::Ignored => "exit 0".to_owned(),
                    Mark::Refused => format!("echo '{REFUSED}' >&2; exit 1"),
                },
                waited = waited.display()
            ),
            0o755,
        );
        // What the stand-in systemd says of the units once the raise is
        // started: each unit and its group, a line each.
        let units = at.join("units");
        let mut laid = String::new();
        if waits {
            let mut listed: Vec<(&str, &str)> = Vec::new();
            for process in processes {
                if !listed.contains(&(process.unit, process.group)) {
                    listed.push((process.unit, process.group));
                    let _ = write!(
                        laid,
                        "printf '%s\\t%s\\n' '{}' '{}' >>'{}'; ",
                        process.unit,
                        process.group,
                        units.display()
                    );
                }
                let group = at.join(format!("sys/fs/cgroup{}", process.group));
                let proc = at.join("proc").join(process.pid.to_string());
                let _ = write!(
                    laid,
                    "mkdir -p '{group}' '{proc}'; echo {pid} >>'{group}/cgroup.procs'; \
                     echo {comm} >'{proc}/comm'; printf 'Name:\\t{comm}\\nCapInh:\\t0000000000000000\\n\
                     CapPrm:\\t{}\\nCapEff:\\t{}\\nCapBnd:\\t000001ffffffffff\\nCapAmb:\\t{}\\n' \
                     >'{proc}/status'; ",
                    process.sets[0],
                    process.sets[1],
                    process.sets[2],
                    group = group.display(),
                    proc = proc.display(),
                    pid = process.pid,
                    comm = process.comm,
                );
            }
        }
        atomos_testkit::executable::write(
            bin.join("systemctl"),
            format!(
                "#!/bin/sh\ncase \"$1 $2 $3\" in \
                 'start atomos-time.service ') rm -f {unset}; : >{kept} ;; \
                 'restart --no-block '*) {laid};; \
                 'show -P ControlGroup') [ ! -e {units} ] || \
                 awk -F '\\t' -v unit=\"$4\" '$1 == unit {{ print $2 }}' {units} ;; \
                 'show -P ActiveState') echo \"show $4\" >>{waited} ;; \
                 'list-units --all --plain') [ ! -e {units} ] || \
                 awk -F '\\t' '{{ print $1 \" loaded active running -\" }}' {units} ;; \
                 esac\nexit 0\n",
                unset = unset.display(),
                kept = kept.display(),
                units = units.display(),
                waited = waited.display(),
            ),
            0o755,
        );
        let ran = atomos_testkit::run::pinned("bash")
            .args(["-c", &rooted(at)])
            .env(
                "PATH",
                format!("{}:/usr/sbin:/usr/bin:/sbin:/bin", bin.display()),
            )
            .output()
            .expect("bash runs");
        assert!(!unset.exists(), "the clock set again, whatever was found");
        let waited = std::fs::read_to_string(&waited).expect("the time service was asked");
        (
            ran.status.success(),
            String::from_utf8_lossy(&ran.stdout).into_owned(),
            kept.exists(),
            waited.lines().map(str::to_owned).collect(),
        )
    }

    /// What the stand-in systemd does once the raise is started: each of
    /// `processes` laid out in its group and in `/proc` under `at`, and
    /// what it says of the units written to `units` -- each unit and its
    /// group, a line each.
    fn laid_out(at: &Path, units: &Path, processes: &[Process<'_>]) -> String {
        let mut laid = String::new();
        let mut listed: Vec<(&str, &str)> = Vec::new();
        for process in processes {
            if !listed.contains(&(process.unit, process.group)) {
                listed.push((process.unit, process.group));
                let _ = write!(
                    laid,
                    "printf '%s\\t%s\\n' '{}' '{}' >>'{}'; ",
                    process.unit,
                    process.group,
                    units.display()
                );
            }
            let group = at.join(format!("sys/fs/cgroup{}", process.group));
            let proc = at.join("proc").join(process.pid.to_string());
            let _ = write!(
                laid,
                "mkdir -p '{group}' '{proc}'; echo {pid} >>'{group}/cgroup.procs'; \
                 echo {comm} >'{proc}/comm'; printf '%s\\0' {cmdline} >'{proc}/cmdline'; \
                 printf 'Name:\\t{comm}\\nCapInh:\\t0000000000000000\\n\
                 CapPrm:\\t{}\\nCapEff:\\t{}\\nCapBnd:\\t000001ffffffffff\\nCapAmb:\\t{}\\n' \
                 >'{proc}/status'; ",
                process.sets[0],
                process.sets[1],
                process.sets[2],
                group = group.display(),
                proc = proc.display(),
                pid = process.pid,
                comm = process.comm,
                cmdline = process.cmdline,
            );
        }
        laid
    }

    /// Requirement: decisions 0078 and 0098, and the finding of 2026-12-23
    /// -- the raise waits for the clock holding no capability, and
    /// no other unit of the updater's holds one meanwhile; a wait run with
    /// `+` fails the claim naming its process.
    #[test]
    #[ignore = "an oracle: needs the pinned bash, awk, cat, tr, sleep and mkdir, and the mechanism stage runs it"]
    fn a_wait_with_no_capability_holds_and_one_holding_them_fails_naming_it() {
        let raise = "atomos-update-raise.service";
        // The raise where its layer puts it (decision 0152), a writer's
        // instance under its template's slice: each read where systemd
        // says its group is.
        let waiting = |sets| Process {
            unit: raise,
            group: "/base.slice/base-agent.slice/atomos-update-raise.service",
            pid: 41,
            comm: "atomos-update",
            cmdline: WAITS,
            sets,
        };
        let writer = |sets| Process {
            unit: "atomos-update-push-a@1.service",
            group: "/system.slice/system-atomos\\x2dupdate\\x2dpush\\x2da.slice/\
                    atomos-update-push-a@1.service",
            pid: 52,
            comm: "atomos-update",
            cmdline: "/usr/lib/atomos/atomos-update take a",
            sets,
        };
        assert_eq!(
            asked(Mark::Taken, true, &[waiting(NONE), writer(NONE)]),
            (true, String::new(), true)
        );
        let (held, said, kept) = asked(Mark::Taken, true, &[waiting(EVERY)]);
        assert!(!held && kept);
        assert!(
            said.contains(&format!(
                "while {raise} waits for the clock (its atomos-update, 41)"
            )) && said.contains(&format!(
                "{raise} (41, atomos-update): CapPrm: 000001ffffffffff"
            )),
            "{said}"
        );
        let (held, said, _) = asked(Mark::Taken, true, &[waiting(NONE), writer(EVERY)]);
        assert!(!held);
        assert!(
            said.contains("atomos-update-push-a@1.service (52, atomos-update)"),
            "{said}"
        );
        // An ambient capability alone is one held.
        let (held, _, _) = asked(
            Mark::Taken,
            true,
            &[waiting([
                "0000000000000000",
                "0000000000000000",
                "0000000000001000",
            ])],
        );
        assert!(!held);
    }

    /// Requirement: the claim holds only of a wait it saw -- a mark of the
    /// clock the kernel refused, a clock the kernel still says is set, or a
    /// raise that does not wait, fails it and says which, the refusal in the
    /// daemon's words; the keeper started again either way.
    #[test]
    #[ignore = "an oracle: needs the pinned bash, awk, cat, tr, sleep and mkdir, and the mechanism stage runs it"]
    fn a_claim_that_finds_no_wait_holds_nothing_and_says_why() {
        assert_eq!(
            asked(Mark::Refused, true, &[]),
            (
                false,
                format!("{REFUSED}\nthe clock would not be marked unsynchronised\n"),
                true
            )
        );
        assert_eq!(
            asked(Mark::Ignored, true, &[]),
            (
                false,
                "the kernel still says the clock is set, or would not say (0)\n".to_owned(),
                true
            )
        );
        assert_eq!(
            asked(Mark::Taken, false, &[]),
            (
                false,
                "the clock is not set, and atomos-update-raise.service does not wait for it \
                 (its group none)\n"
                    .to_owned(),
                true
            )
        );
        // The raise's first condition, the same program, is no wait: a
        // raise that runs it alone does not wait, whatever it holds.
        let group = "/system.slice/atomos-update-raise.service";
        let (held, said, kept) = asked(
            true,
            true,
            &[Process {
                unit: "atomos-update-raise.service",
                group,
                pid: 40,
                comm: "atomos-update",
                cmdline: "/usr/lib/atomos/atomos-update marked-good",
                sets: EVERY,
            }],
        );
        assert!(!held && kept);
        assert_eq!(
            said,
            format!(
                "the clock is not set, and atomos-update-raise.service does not wait for it \
                 (its group {group})\n"
            )
        );
    }

    /// Verifies: M5.189, decision 0078. Technique: state-transition. Oracle:
    /// the waits the time service was asked and the units' states systemd
    /// was asked, in their order.
    ///
    /// The claim leaves the machine as it found it: where the clock was set
    /// as it began, it waits for the clock set again, two minutes at most,
    /// and for the raise's end; where it was not, nothing the machine reached
    /// had set it, and it waits for neither (measured 2026-12-24: three
    /// minutes of every round of a machine whose clock nothing sets).
    #[test]
    #[ignore = "an oracle: needs the pinned bash, awk, cat, tr, sleep and mkdir, and the mechanism stage runs it"]
    fn the_clock_is_waited_for_again_only_where_it_was_set_as_the_claim_began() {
        let waiting = || Process {
            unit: "atomos-update-raise.service",
            group: "/system.slice/atomos-update-raise.service",
            pid: 41,
            comm: "atomos-update",
            cmdline: WAITS,
            sets: NONE,
        };
        assert_eq!(
            asked_from(Clock::Set, Mark::Taken, true, &[waiting()]),
            (
                true,
                String::new(),
                true,
                [
                    "wait 0",
                    "mark-unsynchronised",
                    "wait 0",
                    "wait 120",
                    "show atomos-update-raise.service"
                ]
                .map(str::to_owned)
                .to_vec()
            )
        );
        assert_eq!(
            asked_from(Clock::NotSet, Mark::Taken, true, &[waiting()]),
            (
                true,
                String::new(),
                true,
                ["wait 0", "mark-unsynchronised", "wait 0"]
                    .map(str::to_owned)
                    .to_vec()
            )
        );
    }

    /// Requirement: D-20261224-1329-4 -- the raise's wait is the updater's
    /// own, found by the command line its condition runs, the program named
    /// by its file name. Technique: the names the kernel gives a process.
    /// Oracle: proc(5) (`comm`, the executable's name; `cmdline`, each
    /// argument ended by a NUL).
    #[test]
    fn the_wait_is_found_by_the_command_line_its_condition_runs() {
        assert_eq!(waiting_program(), "atomos-update");
        assert!(PROGRAM.ends_with("/atomos-update"));
        assert_eq!(
            waiting_command_line(),
            "/usr/lib/atomos/atomos-update floor clocked "
        );
    }

    /// Requirement: decision 0078's amendment of 2026-12-23 -- where
    /// something can set the clock, the claim is placed under a timeout,
    /// the keeper the machine's own, and broken by the raise's wait run
    /// with `+`;
    /// where nothing can, the units ask once and there is no wait to look
    /// at. Technique: equivalence partitioning over the clock settable and
    /// not, and the machine serving time and not. Oracle: the claims
    /// derived.
    #[test]
    fn the_claim_is_placed_where_the_raise_waits_and_broken_by_a_plus() {
        use crate::expectations::{Breaker, Check};
        let receiving = super::super::tests::receiving();
        let claims = super::super::derive(&receiving);
        let claim = claims
            .iter()
            .find(|claim| claim.id == "updates:clock_wait_unprivileged")
            .expect("claimed");
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{:?}", claim.check);
        };
        assert_eq!(argv[..4], ["timeout", "240", "bash", "-c"]);
        assert_eq!(super::BOUND, 240);
        // The machine provides its network, and so serves time: the time
        // service keeps its clock there too (roadmap M5.155).
        assert!(crate::schema::time::serves(&receiving));
        assert!(
            argv[4].starts_with(
                "/usr/lib/atomos/atomos-time wait 0 >/dev/null 2>&1; was=$?; \
                 trap '{ systemctl start atomos-time.service; [ $was != 0 ] || { \
                 /usr/lib/atomos/atomos-time wait 120; i=0; while [ $i -lt 60 ] && \
                 [ \"$(systemctl show -P ActiveState atomos-update-raise.service)\" = \
                 activating ]; do sleep 1; i=$((i + 1)); done; }; } >/dev/null 2>&1' EXIT; \
                 systemctl stop atomos-time.service || "
            ),
            "{}",
            argv[4]
        );
        let Breaker::Commands { breaks, mends } = &claim.breaker else {
            panic!("{:?}", claim.breaker);
        };
        assert!(
            breaks.contains("atomos-update-raise.service.d")
                && breaks.contains("[Service]")
                && breaks.contains(
                    "ExecCondition=\nExecCondition=+/usr/lib/atomos/atomos-update floor clocked\n"
                ),
            "{breaks}"
        );
        assert!(mends.ends_with("systemctl daemon-reload"), "{mends}");
        let unclocked = super::super::derive(&super::super::tests::unclocked());
        assert!(
            !unclocked
                .iter()
                .any(|claim| claim.id == "updates:clock_wait_unprivileged")
        );
    }
}
