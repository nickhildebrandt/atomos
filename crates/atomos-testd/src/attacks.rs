// SPDX-License-Identifier: Apache-2.0

//! The attack round (decision 0152): the claims that freeze, kill or starve
//! the workload to prove the base keeps serving, asked after every other
//! claim of a start that asks for them -- each once the machine is back as
//! it was before the round's first, so that no attack meets what the one
//! before it left: a unit of the workload still waiting for its restart,
//! k3s still starting. A machine that does not come back within
//! [`BACK_WITHIN`] is that attack's failure, said by its name; so is an
//! attack whose units outlived their kill, each unit named. Every attack
//! after either is not made, and not judged: never a pass.
//!
//! The round runs with the journal off the console
//! ([`atomos_test_world::ROUND_OFF_THE_CONSOLE`]): no installed machine
//! forwards it there, and a test image's journald, starved beside a fork
//! bomb while it wrote to the serial line, held the console's lock -- and
//! PID 1's own writes there with it -- until no start of the base's began
//! (measurement 0491). The daemon's own lines reach the console all the
//! same, by its unit's stream.

use std::time::{Duration, Instant};

use atomos_monotonic::{Monotonic, Now as _};
use atomos_syscall_process::control_group::group_events;
use atomos_systemd_client::manager;

use crate::answer::{self, Answer, Asking};
use crate::claim::Claim;

/// How long the machine is given to be back as it was before an attack:
/// k3s killed answers ready again within about two minutes of its start
/// (`k3s:below_the_base` gives it four), and every unit's start job ends
/// within its own `TimeoutStartSec=`, systemd's default 90 s.
pub(crate) const BACK_WITHIN: Duration = Duration::from_secs(240);

/// How long systemd is given to say what runs.
const SAID_WITHIN: Duration = Duration::from_secs(30);

/// The slice the workload runs in; the slices beneath it are named after
/// it, `workload-<name>.slice`.
const WORKLOAD: &str = "workload";

/// k3s's unit, which a machine of a cluster runs in its workload.
const K3S: &str = "k3s.service";

/// Where `k3s kubectl` reads the administrator's kubeconfig, as k3s writes
/// it at every start (`atomos_config::project::K3S_KUBECONFIG`, which the
/// tests hold it to; the daemon in the image carries no configuration's
/// model).
pub(crate) const KUBECONFIG: &str = "--kubeconfig=/run/k3s/k3s.yaml";

/// Where the machine's control groups are, cgroup v2's one tree.
const GROUPS: &str = "/sys/fs/cgroup";

/// The journal's daemon, started again to read its configuration: journald
/// of systemd 257 reads it at its start alone, and keeps every unit's
/// stream across it (`FileDescriptorStoreMax=`).
const JOURNALD: &str = "systemd-journald.service";

/// How each of an attack's units' names begins -- the prelude's `attack`
/// names them `atomos-attack-<n>` -- and ends, a service's group.
const ATTACK_UNIT: (&str, &str) = ("atomos-attack-", ".service");

/// What ran in the workload before the round's first attack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Before {
    /// Every service of the workload that was running, starting or
    /// waiting for its restart.
    pub(crate) units: Vec<String>,
}

/// How a program is run for the round, within a time: whether it ended
/// well, and what it printed where it did -- what it said, where not.
pub(crate) type Runner = fn(&[&str], Duration) -> Result<(bool, String), String>;

/// Whether k3s's run whose main process is the one of this ID ended within
/// a time, as it ends: why not, where that could not be read.
type RunEnded = fn(u32, Duration) -> Result<bool, String>;

/// What the round asks of the machine, or of a test's stand-in for it.
#[derive(Clone, Copy)]
struct Machine {
    /// What runs systemd's and k3s's programs.
    run: Runner,
    /// Waits for a run of k3s's to end.
    run_ended: RunEnded,
    /// The time now, by the clock the waits are bounded on.
    now: fn() -> Instant,
}

/// The groups of an attack's units under `root` that still hold a process,
/// by name, in order: each a slice's child or its child's -- the depths the
/// prelude's `killed` kills at -- whose `cgroup.events` says it is
/// `populated 1` (the kernel's cgroup-v2.rst), read by
/// atomos-syscall-process's one reader of it. A group gone -- before its
/// events were opened or while they were read -- or one its processes have
/// all left, is none of them; one whose events could not be
/// read is said as it is, never taken to be empty.
pub(crate) fn outlived_in(root: &std::path::Path) -> Result<Vec<String>, String> {
    outlived_listed(root, &|at| {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(at)? {
            let entry = entry?;
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                found.push(entry.path());
            }
        }
        Ok(found)
    })
}

/// [`outlived_in`], each group's child groups listed by `list`: the file
/// system's, or a test's that finds a slice gone while it is read.
fn outlived_listed(
    root: &std::path::Path,
    list: &dyn Fn(&std::path::Path) -> Result<Vec<std::path::PathBuf>, std::io::Error>,
) -> Result<Vec<String>, String> {
    // A group gone while it is read -- a slice systemd removed meanwhile --
    // has no child.
    let children = |at: &std::path::Path| -> Result<Vec<std::path::PathBuf>, String> {
        match list(at) {
            Ok(mut found) => {
                found.sort();
                Ok(found)
            }
            Err(why) if why.kind() == std::io::ErrorKind::NotFound && at != root => Ok(Vec::new()),
            Err(why) => Err(format!("{}: {why}", at.display())),
        }
    };
    let mut outlived = Vec::new();
    for slice in children(root)? {
        let mut groups = children(&slice)?;
        for group in groups.clone() {
            groups.extend(children(&group)?);
        }
        for group in groups {
            let name = group
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            let (begins, ends) = ATTACK_UNIT;
            if !(name.starts_with(begins) && name.ends_with(ends)) {
                continue;
            }
            let events = group.join("cgroup.events");
            match std::fs::read_to_string(&events) {
                Ok(said) => match group_events::read(&said) {
                    Ok(said) if said.populated => outlived.push(name.to_owned()),
                    Ok(_) => {}
                    Err(why) => return Err(format!("{}: {why}", events.display())),
                },
                Err(why) if gone(&why) => {}
                Err(why) => return Err(format!("{}: {why}", events.display())),
            }
        }
    }
    Ok(outlived)
}

/// Whether `why` a group's file could not be read is that the group is
/// gone: before the file was opened (`ENOENT`), or while it was read --
/// kernfs answers a read of a file whose node the kernel removed meanwhile
/// with `ENODEV` (fs/kernfs/file.c, `kernfs_get_active` failing).
fn gone(why: &std::io::Error) -> bool {
    why.kind() == std::io::ErrorKind::NotFound
        || why.raw_os_error() == Some(atomos_syscall_process::Errno::NODEV.raw_os_error())
}

/// The machine's own: the program run once ([`answer::ran_once`]).
fn on_the_machine(argv: &[&str], patience: Duration) -> Result<(bool, String), String> {
    answer::ran_once(argv, patience)
        .map(|ran| {
            if ran.worked {
                (true, ran.printed)
            } else {
                (false, ran.said)
            }
        })
        .map_err(String::from)
}

/// The machine's own: k3s's run waited for on its manager's private socket,
/// which says its end as it ends ([`crate::units::run_ended`]).
fn k3s_ended(main: u32, within: Duration) -> Result<bool, String> {
    crate::units::run_ended(manager::PRIVATE_SOCKET, (K3S, main), within)
}

/// The start's claims as the round asks them: an attack once the machine
/// is back as it was before the round's first, every other claim as it is.
pub(crate) struct Round {
    /// What ran before the first, read as it is asked.
    before: std::cell::OnceCell<Result<Before, String>>,
    /// Since when the machine has not been back, where it once was not --
    /// or what ran before the round could not be read, or an attack's
    /// units outlived their kill: no attack after that waits for it again,
    /// each not made and not judged at once, so that a machine that does not come back costs the round one
    /// wait, not one an attack -- each up to minutes, which would outlast
    /// what the harness waits for the round's summary.
    gone: std::cell::RefCell<Option<String>>,
    /// What it asks of the machine.
    machine: Machine,
    /// The folder of the machine's control groups, where the attack's
    /// units that still hold a process are read ([`outlived_in`]):
    /// [`GROUPS`], or a test's.
    groups: std::path::PathBuf,
    /// The root the round's drop-in of journald's is laid under: `/`, or a
    /// test's.
    root: std::path::PathBuf,
    /// Whether the journal was taken off the console at the round's first
    /// attack -- why not, where it could not be -- once it was asked.
    off_the_console: std::cell::OnceCell<Result<(), String>>,
}

impl Round {
    /// A round none of whose attacks was made yet, on the machine.
    pub(crate) fn begun() -> Self {
        Self::run_by(
            Machine {
                run: on_the_machine,
                run_ended: k3s_ended,
                now: || Monotonic.now(),
            },
            std::path::PathBuf::from(GROUPS),
            std::path::PathBuf::from("/"),
        )
    }

    /// A round none of whose attacks was made yet, asked of `machine`,
    /// the attack's units outliving it read under `groups` and its
    /// drop-in of journald's laid under `root`.
    const fn run_by(
        machine: Machine,
        groups: std::path::PathBuf,
        root: std::path::PathBuf,
    ) -> Self {
        Self {
            before: std::cell::OnceCell::new(),
            gone: std::cell::RefCell::new(None),
            machine,
            groups,
            root,
            off_the_console: std::cell::OnceCell::new(),
        }
    }

    /// Where the round's drop-in of journald's lies under the round's root.
    fn round_drop_in(&self) -> std::path::PathBuf {
        let (path, _) = atomos_test_world::ROUND_OFF_THE_CONSOLE;
        self.root.join(path.trim_start_matches('/'))
    }

    /// The journal taken off the console for the round: its drop-in laid
    /// and journald started again to read it -- why not, where either
    /// could not be done. The attack is made either way: what it proves is
    /// the base's, and the console only what the harness sees of it.
    fn taken_off_the_console(&self) -> Result<(), String> {
        let (_, text) = atomos_test_world::ROUND_OFF_THE_CONSOLE;
        let file = self.round_drop_in();
        file.parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::write(&file, text))
            .map_err(|why| format!("{}: {why}", file.display()))?;
        self.said(&["systemctl", "restart", JOURNALD], SAID_WITHIN)
            .map(|_| ())
            .map_err(|why| format!("journald did not start again: {why}"))
    }

    /// The round over: where it took the journal off the console, the
    /// journal on it again -- its drop-in taken away and journald started
    /// again -- and what was done said, a line each, for the harness: that
    /// the journal was off the console for the round, or why it could not be
    /// taken off or put back. Nothing where the round made no attack.
    fn ended(&self) -> Vec<String> {
        let Some(taken) = self.off_the_console.get() else {
            return Vec::new();
        };
        let mut said = Vec::new();
        match taken {
            Ok(()) => said.push(
                "TESTD console the journal was off the console for the attack round \
                 (measurement 0491)"
                    .to_owned(),
            ),
            Err(why) => said.push(format!(
                "TESTD console failed\tthe journal was not taken off the console for the attack \
                 round: {why}"
            )),
        }
        let file = self.round_drop_in();
        let put_back = match std::fs::remove_file(&file) {
            Ok(()) => self
                .said(&["systemctl", "restart", JOURNALD], SAID_WITHIN)
                .map(|_| ())
                .map_err(|why| format!("journald did not start again: {why}")),
            Err(why) if why.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(why) => Err(format!("{}: {why}", file.display())),
        };
        if let Err(why) = put_back {
            said.push(format!(
                "TESTD console failed\tthe journal was not put back on the console after the \
                 attack round: {why}"
            ));
        }
        said
    }

    /// The round over, as [`Self::ended`] ends it, each line of it said by
    /// `say`.
    pub(crate) fn ended_said(&self, say: &dyn Fn(&str)) {
        for line in self.ended() {
            say(&line);
        }
    }

    /// `claim` asked by `ask`: where it is an attack, once the machine is
    /// back as it was before the round's first -- its failure, naming why,
    /// where it is not, and the attack not made -- and waited for to be
    /// back again after it, so that the round ends with the machine as it
    /// was: what comes after it, a disturbance of `atomos test`'s among
    /// them, meets no unit still on its way back (the cluster's QEMU run of
    /// 2026-12-25: k3s still starting as another member was paused). A
    /// machine not back after the attack is the attack's failure, whatever
    /// it answered -- its own failure kept beside it -- and so is one whose
    /// units still hold a process once it answered, each unit named: its
    /// claim's cleanup kills their groups and waits for them to be empty,
    /// within the claim's time, so that one still holding a process outlived
    /// its kill, and the attacks after it would meet it (the lobby's kiosk
    /// of 2026-12-26). Every attack after either is not made and not
    /// judged, at once, naming the attack it comes after -- and no wait for
    /// the machine is made for it.
    pub(crate) fn ask(&self, claim: &Claim, ask: impl Fn(&Claim) -> Answer) -> Answer {
        if !claim.attack() {
            return ask(claim);
        }
        if let Some(since) = self.gone.borrow().as_ref() {
            return Answer::Unjudged(format!("not made: {since}"));
        }
        self.off_the_console
            .get_or_init(|| self.taken_off_the_console());
        let before = match self.before.get_or_init(|| self.taken()) {
            Ok(before) => before,
            Err(why) => {
                *self.gone.borrow_mut() = Some(format!(
                    "what ran before the attack round could not be read, before {}",
                    claim.id
                ));
                return Answer::Failed(format!(
                    "not made: what ran before the attack round could not be read: {why}"
                ));
            }
        };
        let waiting = (self.machine.now)();
        if let Err(why) = self.back(before) {
            *self.gone.borrow_mut() = Some(format!(
                "the machine has not been back as it was before the attack round since before {}",
                claim.id
            ));
            return Answer::Failed(format!("not made: {}: {why}", self.not_back(waiting, "")));
        }
        let answered = ask(claim);
        let outlived = match outlived_in(&self.groups) {
            Ok(outlived) if outlived.is_empty() => None,
            Ok(outlived) => Some(format!(
                "its attack's units outlived their kill, each still holding a process: {}",
                outlived.join(", ")
            )),
            Err(why) => Some(format!(
                "whether its attack's units outlived their kill could not be read: {why}"
            )),
        };
        if let Some(outlived) = outlived {
            *self.gone.borrow_mut() = Some(format!("{} came before it, and {outlived}", claim.id));
            // Its own failure first, in its own words, however it failed.
            return Answer::Failed(if answered.fails() {
                format!("{}; and {outlived}", answered.detail())
            } else {
                outlived
            });
        }
        let waiting = (self.machine.now)();
        match self.back(before) {
            Ok(()) => answered,
            Err(why) => {
                *self.gone.borrow_mut() = Some(format!(
                    "the machine has not been back as it was before the attack round since {}",
                    claim.id
                ));
                let not_back = format!("{}: {why}", self.not_back(waiting, " after the attack"));
                // Its own failure first, failed as it failed.
                if answered.fails() {
                    answered.reworded(|own| format!("{own}; and {not_back}"))
                } else {
                    Answer::Failed(not_back)
                }
            }
        }
    }

    /// `ask` as the round asks it: each claim by [`Round::ask`] -- what a
    /// start hands its round.
    pub(crate) fn asking<'a>(
        &'a self,
        ask: impl Fn(&Claim, &Asking) -> Answer + 'a,
    ) -> impl Fn(&Claim, &Asking) -> Answer + 'a {
        move |claim, asking| self.ask(claim, |claim| ask(claim, asking))
    }

    /// What runs in the workload now, as systemd says it.
    fn taken(&self) -> Result<Before, String> {
        let listed = self.said(
            &[
                "systemctl",
                "list-units",
                "--all",
                "--type=service",
                "--no-legend",
                "--plain",
            ],
            SAID_WITHIN,
        )?;
        let names: Vec<&str> = listed
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        if names.is_empty() {
            return Ok(Before { units: Vec::new() });
        }
        let mut argv = vec![
            "systemctl",
            "show",
            "--property=Id,Slice,ActiveState,SubState,Transient",
        ];
        argv.extend(names);
        Ok(Before {
            units: running_in_the_workload(&self.said(&argv, SAID_WITHIN)?),
        })
    }

    /// That the machine was not back, waited for since `waiting`, which is
    /// `when`: the time it was really waited for, beside the one it is
    /// given at most.
    fn not_back(&self, waiting: Instant, when: &str) -> String {
        format!(
            "the machine, waited for {} s of {} s at most{when}, was not back as it was before \
             the attack round",
            (self.machine.now)()
                .saturating_duration_since(waiting)
                .as_secs(),
            BACK_WITHIN.as_secs()
        )
    }

    /// Whether the machine is back as it was `before`, within
    /// [`BACK_WITHIN`]: each unit that ran running again -- started where it
    /// is not, `systemctl start` returning once its job is done, as systemd
    /// says it -- and k3s, where it ran, ready: the machine's own node said
    /// ready by its API, which `kubectl wait` watches.
    ///
    /// A k3s that an attack refused a thread ends only after the attack
    /// did, so that systemd still counts it as running at the start, and
    /// its API resets or refuses the question, which ends `kubectl wait` at
    /// once. systemd had counted it started, its API answering: one that no
    /// longer does is on its way down. Its run's end is waited for then, as
    /// the manager says it, and the units are started and asked again --
    /// for as long as the time holds: each is given what is left of it.
    fn back(&self, before: &Before) -> Result<(), String> {
        if before.units.is_empty() {
            return Ok(());
        }
        let deadline = (self.machine.now)() + BACK_WITHIN;
        let left = || deadline.saturating_duration_since((self.machine.now)());
        let mut start = vec!["systemctl", "start"];
        start.extend(before.units.iter().map(String::as_str));
        loop {
            self.said(&start, left())
                .map_err(|why| format!("the workload's units did not start again: {why}"))?;
            if !before.units.iter().any(|unit| unit == K3S) {
                return Ok(());
            }
            let main = self.said(
                &["systemctl", "show", "--property=MainPID", "--value", K3S],
                SAID_WITHIN.min(left()),
            )?;
            let main: u32 = main
                .trim()
                .parse()
                .map_err(|_| format!("k3s's main process is {main:?}"))?;
            let Err(why) = self.ready(&left) else {
                return Ok(());
            };
            let unready = format!("k3s did not answer ready again: {why}");
            match (self.machine.run_ended)(main, left()) {
                Ok(true) if !left().is_zero() => {}
                Ok(_) => return Err(unready),
                Err(why) => {
                    let mut said = unready;
                    said.push_str("; and whether that k3s ended could not be read: ");
                    said.push_str(&why);
                    return Err(said);
                }
            }
        }
    }

    /// Whether k3s says the machine's own node ready within what is `left`, by
    /// the name k3s gives it, the machine's: another member paused or on
    /// its way back is no business of this one's. k3s lowers a name's
    /// capitals; a machine's name holds none (S-NAME-1, atomos-config's
    /// `machine_names_that_cannot_work_are_rejected`), and a hostname of
    /// its own is refused.
    fn ready(&self, left: &dyn Fn() -> Duration) -> Result<(), String> {
        let named = self.said(&["uname", "-n"], SAID_WITHIN.min(left()))?;
        let within = left();
        let node = format!("node/{}", named.trim());
        // Whole seconds, as `kubectl` counts them, rounded up: nought asks
        // once and waits for nothing.
        let bound = format!("--timeout={}s", within.as_millis().div_ceil(1000));
        self.said(
            &[
                "/usr/bin/k3s",
                "kubectl",
                KUBECONFIG,
                "wait",
                "--for=condition=Ready",
                &node,
                &bound,
            ],
            within,
        )
        .map(drop)
    }

    /// What `argv` printed, where it ended well within `patience`; why not,
    /// where it did not.
    fn said(&self, argv: &[&str], patience: Duration) -> Result<String, String> {
        match (self.machine.run)(argv, patience)? {
            (true, printed) => Ok(printed),
            (false, said) => Err(said.trim().to_owned()),
        }
    }
}

/// The services `shown` -- `systemctl show` of each, `Id`, `Slice`,
/// `ActiveState`, `SubState` and `Transient`, a blank line apart -- says
/// are in the workload's slice or one beneath it and running, starting, or
/// waiting for their restart: each a unit of a file, which a start finds
/// again -- not one made for a while, which is gone once it ends.
pub(crate) fn running_in_the_workload(shown: &str) -> Vec<String> {
    shown
        .split("\n\n")
        .filter_map(|unit| {
            let property = |name: &str| {
                unit.lines()
                    .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
                    .unwrap_or_default()
            };
            let slice = property("Slice");
            let in_the_workload = slice
                .strip_suffix(".slice")
                .is_some_and(|slice| slice == WORKLOAD || slice.starts_with("workload-"));
            let running = matches!(
                property("ActiveState"),
                "active" | "reloading" | "activating" | "refreshing"
            ) || property("SubState").starts_with("auto-restart");
            let kept = property("Transient") != "yes";
            (in_the_workload && running && kept).then(|| property("Id").to_owned())
        })
        .filter(|id| !id.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::time::Duration;

    use atomos_monotonic::{Moved, Now as _};

    use super::{
        BACK_WITHIN, Machine, Round, SAID_WITHIN, on_the_machine, outlived_in,
        running_in_the_workload,
    };
    use crate::answer::{Answer, Asking};
    use crate::claim::Claim;

    #[test]
    fn k3s_is_asked_by_the_kubeconfig_it_writes() {
        assert_eq!(
            super::KUBECONFIG.strip_prefix("--kubeconfig="),
            Some(atomos_config::project::K3S_KUBECONFIG)
        );
    }

    /// How the stand-in answers a program that begins so -- once a claim
    /// was made, where it begins `after:`, and until a run of k3s's was
    /// waited for after it, where it begins `dying:` -- ended well or not,
    /// with what it said.
    type Answered = (&'static str, bool, &'static str);

    /// A program the stand-in was asked to run, with its patience.
    type Asked = (String, Duration);

    thread_local! {
        /// What the stand-in for the machine was asked, and how it answers.
        static ASKED: RefCell<(Vec<Asked>, Vec<Answered>)> =
            const { RefCell::new((Vec::new(), Vec::new())) };
        /// The stand-in's clock, which only its waits move.
        static CLOCK: Moved = Moved::new();
    }

    /// The stand-in for the machine.
    const STOOD_IN: Machine = Machine {
        run: stood_in,
        run_ended: run_ended_stood_in,
        now: || CLOCK.with(Moved::now),
    };

    /// What the record of the programs run says where a run of k3s's was
    /// waited for, its main process after it.
    const WAITED_FOR: &str = "waited for ";

    /// A run of k3s's waited for on the stand-in, as the answer set for it
    /// says: ended, a third of the round's bound later; or not
    /// readable, with why; and one no answer is set for runs on for the
    /// whole time.
    fn run_ended_stood_in(main: u32, within: Duration) -> Result<bool, String> {
        let run = format!("{WAITED_FOR}{main}");
        let answer = ASKED.with_borrow_mut(|(asked, answers)| {
            asked.push((run.clone(), within));
            answers.iter().find(|(begins, ..)| *begins == run).copied()
        });
        let (ended, takes) = match answer {
            Some((_, false, why)) => return Err(why.to_owned()),
            Some(_) => (true, BACK_WITHIN / 3),
            None => (false, within),
        };
        CLOCK.with(|clock| clock.advance(takes));
        Ok(ended)
    }

    /// The machine stood in for: `argv` recorded with its patience, and
    /// answered as the answers set for its beginning say -- ended well with
    /// nothing said, where none is set.
    fn stood_in(argv: &[&str], patience: Duration) -> Result<(bool, String), String> {
        ASKED.with_borrow_mut(|(asked, answers)| {
            let run = argv.join(" ");
            let after = asked.iter().any(|(run, _)| run.starts_with(MADE));
            let waited = asked.iter().any(|(run, _)| run.starts_with(WAITED_FOR));
            asked.push((run.clone(), patience));
            if run == MAIN && !answers.iter().any(|(begins, ..)| *begins == MAIN) {
                return Ok((true, "41\n".to_owned()));
            }
            Ok(answers
                .iter()
                .find(|(begins, _, _)| match begins.split_once(':') {
                    Some(("after", begins)) => after && run.starts_with(begins),
                    Some(("dying", begins)) => after && !waited && run.starts_with(begins),
                    _ => run.starts_with(begins),
                })
                .map_or((true, String::new()), |(_, worked, said)| {
                    (*worked, (*said).to_owned())
                }))
        })
    }

    /// How k3s's main process is asked, which the stand-in says is 41
    /// where no answer is set for it.
    const MAIN: &str = "systemctl show --property=MainPID --value k3s.service";

    /// What the record of the programs run says where a claim was made.
    const MADE: &str = "made ";

    /// What the id of a claim holds whose attack's units the stand-in says
    /// outlived it.
    const OUTLIVES: &str = "_outlives";

    /// The attack's units the stand-in leaves holding a process once the
    /// claim `id` was made, as the kernel's groups under `groups` say it:
    /// two, where its id holds [`OUTLIVES`], and none where not.
    fn stand_in_groups(groups: &std::path::Path, id: &str) {
        let slice = groups.join("workload.slice");
        if slice.exists() {
            std::fs::remove_dir_all(&slice).expect("the last claim's groups gone");
        }
        if id.contains(OUTLIVES) {
            for unit in ["atomos-attack-1.service", "atomos-attack-3.service"] {
                let at = slice.join(unit);
                std::fs::create_dir_all(&at).expect("a group");
                std::fs::write(at.join("cgroup.events"), "populated 1\nfrozen 0\n")
                    .expect("its events");
            }
        }
    }

    /// How the id of a claim the stand-in fails ends.
    const FAILS: &str = "_fails";

    /// How the id of a claim the stand-in leaves with no answer ends.
    const UNANSWERED: &str = "_unanswered";

    /// What the machine's name is, as `uname -n` says it.
    const NAMED: Answered = ("uname -n", true, "node2\n");

    /// A round on the stand-in, its programs answered as `answers` says,
    /// and the claims `ids` asked of it in turn, each held but one whose id
    /// ends in [`FAILS`]: what each was answered, the claims asked, and the
    /// programs run, each claim made among them where it was.
    fn asked_of(
        answers: Vec<Answered>,
        ids: &[(&str, &str)],
    ) -> (Vec<Answer>, Vec<String>, Vec<Asked>) {
        asked_in(answers, ids, true)
    }

    /// [`asked_of`], the machine's groups a folder of the stand-in's that
    /// can be read where `readable`, and one that is not there where not.
    fn asked_in(
        answers: Vec<Answered>,
        ids: &[(&str, &str)],
        readable: bool,
    ) -> (Vec<Answer>, Vec<String>, Vec<Asked>) {
        ASKED.with_borrow_mut(|asked| *asked = (Vec::new(), answers));
        let folder = tempfile::tempdir().expect("a folder of the machine's groups");
        let groups = if readable {
            folder.path().to_owned()
        } else {
            folder.path().join("none")
        };
        let root = tempfile::tempdir().expect("a root of the machine's");
        let round = Round::run_by(STOOD_IN, groups.clone(), root.path().to_owned());
        let made = RefCell::new(Vec::new());
        let answered = ids
            .iter()
            .map(|(id, kind)| {
                let claim = Claim {
                    id: (*id).to_owned(),
                    origin: "x:-".to_owned(),
                    live: true,
                    kind: (*kind).to_owned(),
                    fields: vec!["true".to_owned()],
                };
                round.asking(|claim: &Claim, _: &Asking| {
                    made.borrow_mut().push(claim.id.clone());
                    if readable {
                        stand_in_groups(&groups, &claim.id);
                    }
                    ASKED.with_borrow_mut(|(asked, _)| {
                        asked.push((format!("{MADE}{}", claim.id), Duration::ZERO));
                    });
                    if claim.id.ends_with(FAILS) {
                        Answer::Failed("its own failure".to_owned())
                    } else if claim.id.ends_with(UNANSWERED) {
                        Answer::Silent("its own silence".to_owned())
                    } else if claim.id.ends_with("_refused") {
                        Answer::Refused("its own refusal".to_owned())
                    } else {
                        Answer::Ok(crate::answer::content(""))
                    }
                })(&claim, &Asking::default())
            })
            .collect();
        let ran = ASKED.with_borrow_mut(|(asked, _)| std::mem::take(asked));
        (answered, made.into_inner(), ran)
    }

    /// What `systemctl show` says of k3s waiting for its restart and of a
    /// service running, both in the workload.
    const SHOWN: &str = "Id=k3s.service\nSlice=workload.slice\nActiveState=activating\n\
                         SubState=auto-restart\nTransient=no\n\n\
                         Id=web.service\nSlice=workload.slice\nActiveState=active\n\
                         SubState=running\nTransient=no\n";

    #[test]
    fn each_attack_is_made_once_the_workload_and_k3s_are_back() {
        // Requirement: decision 0152, amended 2026-12-25 -- each attack once
        // the machine is back as it was before the round's first. Technique:
        // state transition over the round: what ran read once, before the
        // first attack; each attack then waits for the units started again
        // and for k3s ready; a claim that is no attack is asked as it is.
        // Oracle: systemctl(1)'s start returning once its jobs are done, and
        // kubectl wait's condition.
        let (answered, made, ran) = asked_of(
            vec![
                (
                    "systemctl list-units",
                    true,
                    "k3s.service loaded activating auto-restart k3s\n\
                                               web.service loaded active running web\n",
                ),
                ("systemctl show", true, SHOWN),
                NAMED,
            ],
            &[
                ("system:hostname", "file-exists"),
                ("exhaustion:fork_bomb", "attack"),
                ("layers:lower_layers_serve", "attack"),
            ],
        );
        assert_eq!(
            answered,
            [
                Answer::Ok(crate::answer::content("")),
                Answer::Ok(crate::answer::content("")),
                Answer::Ok(crate::answer::content(""))
            ]
        );
        assert_eq!(
            made,
            [
                "system:hostname",
                "exhaustion:fork_bomb",
                "layers:lower_layers_serve"
            ]
        );
        let read = |run: &str| (run.to_owned(), SAID_WITHIN);
        let back = [
            (
                "systemctl start k3s.service web.service".to_owned(),
                BACK_WITHIN,
            ),
            (MAIN.to_owned(), SAID_WITHIN),
            ("uname -n".to_owned(), SAID_WITHIN),
            (
                "/usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml wait --for=condition=Ready \
                 node/node2 --timeout=240s"
                    .to_owned(),
                BACK_WITHIN,
            ),
        ];
        let made = |id: &str| (format!("{MADE}{id}"), Duration::ZERO);
        // What ran read once; the machine back before each attack and after
        // it; a claim that is no attack made as it is.
        let expected: Vec<Asked> = [
            made("system:hostname"),
            // The journal off the console at the round's first attack.
            read("systemctl restart systemd-journald.service"),
            read("systemctl list-units --all --type=service --no-legend --plain"),
            read(
                "systemctl show --property=Id,Slice,ActiveState,SubState,Transient \
                 k3s.service web.service",
            ),
        ]
        .into_iter()
        .chain(back.clone())
        .chain([made("exhaustion:fork_bomb")])
        .chain(back.clone())
        .chain(back.clone())
        .chain([made("layers:lower_layers_serve")])
        .chain(back)
        .collect();
        assert_eq!(ran, expected);
    }

    #[test]
    fn a_machine_not_back_fails_the_attack_unmade_and_an_empty_workload_waits_for_nothing() {
        // Technique: error guessing over each program the round runs:
        // systemd's list unread, a unit that does not start again, k3s not
        // ready, before the attack or after it; and a workload with nothing
        // in it, which nothing is waited for. Oracle: the attack's failure
        // names why, and before it, it is not made.
        let not_made = |answered: &[Answer], why: &str| match answered {
            [Answer::Failed(said)] => assert!(said.contains(why), "{said}"),
            other => panic!("{other:?}"),
        };
        let attack = [("exhaustion:fork_bomb", "attack")];
        let (answered, made, _) =
            asked_of(vec![("systemctl list-units", false, "no bus\n")], &attack);
        not_made(
            &answered,
            "what ran before the attack round could not be read: no bus",
        );
        assert_eq!(made, Vec::<String>::new());
        // The attacks after it are not made, and not judged: the first is
        // the round's failure, and no attack after it is blamed for it.
        let (answered, made, _) = asked_of(
            vec![("systemctl list-units", false, "no bus\n")],
            &[
                ("exhaustion:fork_bomb", "attack"),
                ("exhaustion:thread_bomb", "attack"),
            ],
        );
        assert!(
            matches!(
                answered.as_slice(),
                [Answer::Failed(first), Answer::Unjudged(second)]
                    if first.contains("could not be read: no bus")
                        && second == "not made: what ran before the attack round could not be \
                                      read, before exhaustion:fork_bomb"
            ),
            "{answered:?}"
        );
        assert_eq!(made, Vec::<String>::new());
        let listed = (
            "systemctl list-units",
            true,
            "k3s.service loaded\nweb.service loaded\n",
        );
        let (answered, made, _) = asked_of(
            vec![
                listed,
                ("systemctl show", true, SHOWN),
                NAMED,
                ("systemctl start", false, "web failed\n"),
            ],
            &attack,
        );
        not_made(
            &answered,
            "the workload's units did not start again: web failed",
        );
        assert_eq!(made, Vec::<String>::new());
        let (answered, made, _) = asked_of(
            vec![
                listed,
                ("systemctl show", true, SHOWN),
                NAMED,
                ("/usr/bin/k3s", false, "timed out\n"),
            ],
            &attack,
        );
        not_made(
            &answered,
            "the machine, waited for 240 s of 240 s at most, was not back as it was before the \
             attack round: k3s did not answer ready again: timed out",
        );
        assert_eq!(made, Vec::<String>::new());
        let web = "Id=web.service\nSlice=workload.slice\nActiveState=active\nSubState=running\n";
        let (answered, _, ran) = asked_of(vec![listed, ("systemctl show", true, web)], &attack);
        assert_eq!(answered, [Answer::Ok(crate::answer::content(""))]);
        assert_eq!(
            ran.last(),
            Some(&("systemctl start web.service".to_owned(), BACK_WITHIN)),
            "no k3s waited for where none ran: {ran:?}"
        );
        for listed in ["", "web.service loaded\n"] {
            let (answered, made, ran) = asked_of(
                vec![
                    ("systemctl list-units", true, listed),
                    ("systemctl show", true, ""),
                ],
                &attack,
            );
            assert_eq!(
                (answered, made),
                (
                    vec![Answer::Ok(crate::answer::content(""))],
                    vec!["exhaustion:fork_bomb".to_owned()]
                )
            );
            assert!(
                ran.iter()
                    .all(|(run, _)| !run.starts_with("systemctl start")),
                "{ran:?}"
            );
        }
    }

    #[test]
    fn an_attack_the_machine_is_not_back_after_fails_and_none_after_it_is_made() {
        // Requirement: decision 0152, amended 2026-12-25 -- a machine that
        // does not come back is that attack's failure, said by name; one
        // that does not come back costs the round one wait. Technique:
        // error guessing, k3s not ready after an attack that failed itself.
        // Oracle: the attack's own failure kept, and the next failing at
        // once with nothing run.
        let listed = (
            "systemctl list-units",
            true,
            "k3s.service loaded\nweb.service loaded\n",
        );
        // Made, and the machine not back after it: the attack's failure,
        // its own kept beside it; and the attack after it not made, at
        // once, with nothing run to wait for the machine again.
        let (answered, made, ran) = asked_of(
            vec![
                listed,
                ("systemctl show", true, SHOWN),
                NAMED,
                ("after:/usr/bin/k3s", false, "timed out\n"),
            ],
            &[
                ("exhaustion:fork_bomb_fails", "attack"),
                ("exhaustion:log_flood", "attack"),
            ],
        );
        assert_eq!(
            answered,
            [
                Answer::Failed(
                    "its own failure; and the machine, waited for 240 s of 240 s at most after \
                     the attack, was not back as it was before the attack round: k3s did not \
                     answer ready again: timed out"
                        .to_owned()
                ),
                Answer::Unjudged(
                    "not made: the machine has not been back as it was before the attack round \
                     since exhaustion:fork_bomb_fails"
                        .to_owned()
                )
            ]
        );
        assert_eq!(made, ["exhaustion:fork_bomb_fails"]);
        // One that held, and the machine not back after it: its failure
        // for that alone.
        let (answered, _, _) = asked_of(
            vec![
                listed,
                ("systemctl show", true, SHOWN),
                NAMED,
                ("after:/usr/bin/k3s", false, "timed out\n"),
            ],
            &[("exhaustion:log_flood", "attack")],
        );
        assert_eq!(
            answered,
            [Answer::Failed(
                "the machine, waited for 240 s of 240 s at most after the attack, was not back \
                 as it was before the attack round: k3s did not answer ready again: timed out"
                    .to_owned()
            )]
        );
        // One that met no answer of its own, and the machine not back
        // after it: no answer still, the machine's said after it
        // (M3.226).
        let (answered, _, _) = asked_of(
            vec![
                listed,
                ("systemctl show", true, SHOWN),
                NAMED,
                ("after:/usr/bin/k3s", false, "timed out\n"),
            ],
            &[("exhaustion:log_flood_unanswered", "attack")],
        );
        assert_eq!(
            answered,
            [Answer::Silent(
                "its own silence; and the machine, waited for 240 s of 240 s at most after the \
                 attack, was not back as it was before the attack round: k3s did not answer \
                 ready again: timed out"
                    .to_owned()
            )]
        );
        assert!(
            ran.last()
                .is_some_and(|(run, _)| *run == format!("{WAITED_FOR}41")),
            "nothing run after the machine stayed gone, the end of its k3s waited for: {ran:?}"
        );
    }

    /// Verifies: decision 0152, amended 2026-12-25: an attack's machine is
    /// waited for to be back within the round's bound. Technique:
    /// state-transition. Oracle: specification. Escape: ESC-101.
    /// A k3s an attack refused a thread still counts as running as the
    /// units are started, and refuses its API's question: its run's end is
    /// waited for, the units started and k3s asked again, in the time left
    /// -- and the attack keeps its own answer where that one is ready. One
    /// that ends over and over costs the bound and no more, and one whose
    /// end cannot be read the time it took, which the failure names.
    #[test]
    fn a_k3s_that_refuses_as_it_ends_is_waited_for_and_asked_again_within_the_bound() {
        const REFUSED: &str = "dial tcp 127.0.0.1:6443: connect: connection refused\n";
        let asked = |more: Vec<Answered>| {
            let mut answers = vec![
                ("systemctl list-units", true, "k3s.service loaded\n"),
                (
                    "systemctl show --property=Id",
                    true,
                    "Id=k3s.service\nSlice=workload.slice\nActiveState=active\n\
                     SubState=running\nTransient=no\n",
                ),
                NAMED,
            ];
            answers.extend(more);
            let (answered, _, ran) = asked_of(answers, &[("exhaustion:thread_bomb", "attack")]);
            let after: Vec<Asked> = ran
                .into_iter()
                .skip_while(|(run, _)| !run.starts_with(MADE))
                .skip(1)
                .collect();
            (answered, after)
        };
        let round_of = |left: Duration| {
            [
                ("systemctl start k3s.service".to_owned(), left),
                (MAIN.to_owned(), SAID_WITHIN),
                ("uname -n".to_owned(), SAID_WITHIN),
                (
                    format!(
                        "/usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml wait \
                         --for=condition=Ready node/node2 --timeout={}s",
                        left.as_secs()
                    ),
                    left,
                ),
            ]
        };
        let waited = |left: Duration| (format!("{WAITED_FOR}41"), left);
        let (then, last) = (BACK_WITHIN / 3 * 2, BACK_WITHIN / 3);
        // Refused, then ready once that k3s ended and was started again.
        let (answered, after) = asked(vec![
            ("dying:/usr/bin/k3s", false, REFUSED),
            ("waited for 41", true, ""),
        ]);
        assert_eq!(answered, [Answer::Ok(crate::answer::content(""))]);
        let mut expected = round_of(BACK_WITHIN).to_vec();
        expected.push(waited(BACK_WITHIN));
        expected.extend(round_of(then));
        assert_eq!(after, expected);
        // Refused by every k3s started: the bound, and no more.
        let (answered, after) = asked(vec![
            ("after:/usr/bin/k3s", false, REFUSED),
            ("waited for 41", true, ""),
        ]);
        let failed = |waited: u64, why: &str| {
            [Answer::Failed(format!(
                "the machine, waited for {waited} s of 240 s at most after the attack, was not \
                 back as it was before the attack round: k3s did not answer ready again: dial \
                 tcp 127.0.0.1:6443: connect: connection refused{why}"
            ))]
        };
        assert_eq!(answered, failed(240, ""));
        assert_eq!(
            after
                .into_iter()
                .filter(|(run, _)| run.starts_with(WAITED_FOR))
                .collect::<Vec<_>>(),
            [waited(BACK_WITHIN), waited(then), waited(last)]
        );
        // Its end not read: said, with the time it took, none here.
        let (answered, _) = asked(vec![
            ("after:/usr/bin/k3s", false, REFUSED),
            ("waited for 41", false, "its manager could not be reached"),
        ]);
        assert_eq!(
            answered,
            failed(
                0,
                "; and whether that k3s ended could not be read: its manager could not be reached"
            )
        );
        // No main process said where systemd counts it started: said so.
        let (answered, _) = asked(vec![(MAIN, true, "none\n")]);
        assert!(
            matches!(&answered[..], [Answer::Failed(why)]
                if why.ends_with(r#"k3s's main process is "none\n""#)),
            "{answered:?}"
        );
    }

    /// Verifies: REQ-BOOT-211. Technique: state-transition. Oracle: specification.
    #[test]
    fn an_attack_whose_units_outlive_their_kill_fails_by_name_and_none_after_it_is_judged() {
        // The coordinator's ruling of 2026-12-26: an attack unit not ended
        // after its kill makes its own claim red by name; the attacks after
        // it are not made, and not judged, which is no pass. The round: an
        // attack whose units outlive it, held or failed of itself, then two
        // more, and a claim that is no attack after them; the attack's own
        // failure kept, each unit named, and nothing made or waited for
        // after it.
        let listed = ("systemctl list-units", true, "web.service loaded\n");
        let web = "Id=web.service\nSlice=workload.slice\nActiveState=active\nSubState=running\n";
        let outlived = "its attack's units outlived their kill, each still holding a process: \
                        atomos-attack-1.service, atomos-attack-3.service";
        let not_judged = Answer::Unjudged(format!(
            "not made: exhaustion:fork_bomb_outlives came before it, and {outlived}"
        ));
        let (answered, made, ran) = asked_of(
            vec![listed, ("systemctl show", true, web)],
            &[
                ("exhaustion:fork_bomb_outlives", "attack"),
                ("exhaustion:thread_bomb", "attack"),
                ("exhaustion:memory_bomb", "attack"),
                ("system:hostname", "file-exists"),
            ],
        );
        assert_eq!(
            answered,
            [
                Answer::Failed(outlived.to_owned()),
                not_judged.clone(),
                not_judged,
                Answer::Ok(crate::answer::content(""))
            ]
        );
        assert_eq!(made, ["exhaustion:fork_bomb_outlives", "system:hostname"]);
        assert_eq!(
            ran.iter()
                .filter(|(run, _)| run.starts_with("systemctl start"))
                .count(),
            1,
            "the machine waited for once, before the attack, never after it: {ran:?}"
        );
        // Failed of itself, by another answer, a refusal or none: its own
        // words kept beside.
        for (id, own) in [
            ("exhaustion:fork_bomb_outlives_fails", "failure"),
            ("exhaustion:fork_bomb_outlives_refused", "refusal"),
            ("exhaustion:fork_bomb_outlives_unanswered", "silence"),
        ] {
            let (answered, _, _) = asked_of(
                vec![listed, ("systemctl show", true, web)],
                &[(id, "attack")],
            );
            assert_eq!(
                answered,
                [Answer::Failed(format!("its own {own}; and {outlived}"))]
            );
        }
    }

    /// Verifies: REQ-BOOT-211. Technique: fault-injection. Oracle: specification.
    #[test]
    fn an_attack_whose_groups_cannot_be_read_fails_and_none_after_it_is_judged() {
        // The machine's groups not there to be read: the attack is not
        // taken to have left nothing behind -- its claim fails, saying the
        // folder, and the attacks after it are not made.
        let listed = ("systemctl list-units", true, "web.service loaded\n");
        let web = "Id=web.service\nSlice=workload.slice\nActiveState=active\nSubState=running\n";
        let (answered, made, _) = asked_in(
            vec![listed, ("systemctl show", true, web)],
            &[
                ("exhaustion:fork_bomb", "attack"),
                ("exhaustion:thread_bomb", "attack"),
            ],
            false,
        );
        assert_eq!(made, ["exhaustion:fork_bomb"]);
        let [Answer::Failed(why), Answer::Unjudged(after)] = answered.as_slice() else {
            panic!("failed, then not judged: {answered:?}");
        };
        assert!(
            why.starts_with("whether its attack's units outlived their kill could not be read: ")
                && why.contains("/none: "),
            "{why}"
        );
        assert!(
            after.starts_with("not made: exhaustion:fork_bomb came before it"),
            "{after}"
        );
    }

    /// Verifies: REQ-BOOT-211. Technique: fault-injection. Oracle: the kernel's
    /// cgroup-v2.rst (a slice systemd removes is gone while it is read).
    #[test]
    fn a_slice_gone_while_it_is_listed_has_no_group_and_the_root_gone_is_said() {
        // A slice listed under the root and gone before its own groups are
        // listed: none of its groups outlived anything; the root itself
        // gone is no empty machine but an error.
        let root = std::path::Path::new("/groups");
        let slice = root.join("workload.slice");
        let gone = |at: &std::path::Path| -> Result<Vec<std::path::PathBuf>, std::io::Error> {
            if at == root {
                Ok(vec![slice.clone()])
            } else {
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            }
        };
        assert_eq!(super::outlived_listed(root, &gone), Ok(Vec::new()));
        let none = |_: &std::path::Path| -> Result<Vec<std::path::PathBuf>, std::io::Error> {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        };
        assert!(
            super::outlived_listed(root, &none).is_err_and(|why| why.starts_with("/groups: ")),
            "the root gone is said"
        );
    }

    /// Verifies: REQ-BOOT-211. Technique: partition. Oracle: specification.
    #[test]
    fn the_attack_s_groups_that_hold_a_process_are_read_at_both_depths() {
        // A group: an attack's unit populated, empty, gone; at a slice's
        // child and its child's; a unit whose name only begins alike; one
        // whose events cannot be read -- as cgroup-v2.rst's `cgroup.events`
        // says `populated`.
        let root = tempfile::tempdir().expect("a directory");
        let group = |path: &str, events: Option<&str>| {
            let at = root.path().join(path);
            std::fs::create_dir_all(&at).expect("a group");
            if let Some(events) = events {
                std::fs::write(at.join("cgroup.events"), events).expect("its events");
            }
        };
        group(
            "workload.slice/atomos-attack-1.service",
            Some("populated 1\nfrozen 0\n"),
        );
        group(
            "workload.slice/atomos-attack-2.service",
            Some("populated 0\nfrozen 0\n"),
        );
        group("workload.slice/atomos-attack-3.service", None);
        group(
            "workload.slice/workload-x.slice/atomos-attack-4.service",
            Some("populated 1\nfrozen 0\n"),
        );
        group(
            "base.slice/atomos-attacker.service",
            Some("populated 1\nfrozen 0\n"),
        );
        group(
            "base.slice/atomos-attack-5.scope",
            Some("populated 1\nfrozen 0\n"),
        );
        std::fs::write(root.path().join("cgroup.procs"), "1\n").expect("a file");
        assert_eq!(
            outlived_in(root.path()),
            Ok(vec![
                "atomos-attack-1.service".to_owned(),
                "atomos-attack-4.service".to_owned()
            ])
        );
        let unread = root.path().join("base.slice/atomos-attack-6.service");
        std::fs::create_dir_all(unread.join("cgroup.events")).expect("a directory in its place");
        assert!(
            outlived_in(root.path()).is_err_and(|why| why.contains("atomos-attack-6.service")),
            "events that cannot be read are said, never taken to be empty"
        );
        assert!(outlived_in(&root.path().join("none")).is_err());
    }

    /// Verifies: REQ-BOOT-211. Technique: partition. Oracle: specification,
    /// the kernel's kernfs (a file of a node removed while open answers
    /// `ENODEV`).
    #[test]
    fn a_group_removed_while_it_is_read_is_gone_and_any_other_error_is_not() {
        for (errno, is_gone) in [
            (atomos_syscall_process::Errno::NOENT, true),
            (atomos_syscall_process::Errno::NODEV, true),
            (atomos_syscall_process::Errno::ACCESS, false),
            (atomos_syscall_process::Errno::BUSY, false),
        ] {
            let why = std::io::Error::from_raw_os_error(errno.raw_os_error());
            assert_eq!(super::gone(&why), is_gone, "{why}");
        }
    }

    #[test]
    fn on_the_machine_a_program_says_what_it_printed_or_why_it_failed() {
        // Technique: equivalence partitioning over how a program ends: well,
        // with what it printed, or not, with what it complained of. Oracle:
        // echo(1) and cat(1) on a file that is not there.
        assert_eq!(
            on_the_machine(&["echo", "back"], SAID_WITHIN),
            Ok((true, "back\n".to_owned()))
        );
        let failed = on_the_machine(&["cat", "/nonexistent/atomos-attack-round"], SAID_WITHIN);
        assert!(
            matches!(&failed, Ok((false, said)) if said.contains("/nonexistent/atomos-attack-round")),
            "{failed:?}"
        );
        // No process has the highest ID a number holds: a run of it has
        // ended, or its manager could not be asked, whoever runs the test.
        assert_ne!(super::k3s_ended(u32::MAX, Duration::ZERO), Ok(false));
    }

    #[test]
    fn the_workload_s_running_units_are_its_own_and_its_slices_waiting_ones_among_them() {
        // Requirement: decision 0152, amended 2026-12-25 -- each attack is
        // made once the machine is back as it was. Technique: equivalence
        // partitioning over the slice (the workload's, one beneath it, the
        // base's, one whose name only begins alike), the state (running,
        // starting, waiting for its restart -- k3s killed by the attack
        // before, the cluster's QEMU run of 2026-12-25 -- stopped, failed)
        // and a unit made for a while, which no start finds again.
        // Oracle: systemd.unit(5), the slice's name its path.
        let shown = "Id=k3s.service\nSlice=workload.slice\nActiveState=activating\n\
                     SubState=auto-restart\n\n\
                     Id=web.service\nSlice=workload.slice\nActiveState=active\nSubState=running\n\n\
                     Id=pod.service\nSlice=workload-pods.slice\nActiveState=activating\n\
                     SubState=start\n\n\
                     Id=old.service\nSlice=workload.slice\nActiveState=deactivating\n\
                     SubState=auto-restart-queued\n\n\
                     Id=done.service\nSlice=workload.slice\nActiveState=inactive\nSubState=dead\n\n\
                     Id=broken.service\nSlice=workload.slice\nActiveState=failed\n\
                     SubState=failed\n\n\
                     Id=journald.service\nSlice=base-storage.slice\nActiveState=active\n\
                     SubState=running\n\n\
                     Id=look.service\nSlice=workloads.slice\nActiveState=active\nSubState=running\n\n\
                     Id=run-u7.service\nSlice=workload.slice\nActiveState=active\nSubState=running\n\
                     Transient=yes\n";
        assert_eq!(
            running_in_the_workload(shown),
            ["k3s.service", "web.service", "pod.service", "old.service"]
        );
        assert_eq!(running_in_the_workload(""), Vec::<String>::new());
    }

    /// A claim of `kind` by the name `id`, as the round is handed one.
    fn claim(id: &str, kind: &str) -> Claim {
        Claim {
            id: id.to_owned(),
            origin: "x:-".to_owned(),
            live: true,
            kind: kind.to_owned(),
            fields: vec!["true".to_owned()],
        }
    }

    /// Verifies: REQ-BOOT-228. Technique: state-transition, fault-injection.
    /// Oracle: specification.
    #[test]
    fn the_round_takes_the_journal_off_the_console_for_its_attacks_and_puts_it_back() {
        // Measurement 0491: a test image's journald, starved beside a fork
        // bomb while it wrote to the serial line, held the console's lock,
        // and PID 1's writes with it, until no start of the base's began.
        // Partitions: a start that makes no attack -- nothing laid, nothing
        // said; a round of attacks -- the drop-in laid and journald started
        // again once, before the first attack's machine is read, and both
        // undone and said at the end; journald that does not start again --
        // the attacks made all the same, and why said, taking it off and
        // putting it back.
        let (_, text) = atomos_test_world::ROUND_OFF_THE_CONSOLE;
        assert!(text.ends_with("[Journal]\nForwardToConsole=no\n"), "{text}");
        let round_on = |answers: Vec<Answered>| {
            ASKED.with_borrow_mut(|asked| *asked = (Vec::new(), answers));
            let root = tempfile::tempdir().expect("a root of the machine's");
            let groups = tempfile::tempdir().expect("a folder of the machine's groups");
            let round = Round::run_by(STOOD_IN, groups.path().to_owned(), root.path().to_owned());
            (root, groups, round)
        };
        let laid = |root: &std::path::Path| {
            std::fs::read_to_string(
                root.join("run/systemd/journald.conf.d/60-atomos-attack-round.conf"),
            )
            .ok()
        };
        let restarts = || {
            ASKED.with_borrow(|(asked, _)| {
                asked
                    .iter()
                    .filter(|(run, _)| run == "systemctl restart systemd-journald.service")
                    .count()
            })
        };

        let (root, _groups, round) = round_on(Vec::new());
        assert_eq!(
            round.ask(&claim("system:hostname", "file-exists"), |_| Answer::Ok(
                crate::answer::content("")
            )),
            Answer::Ok(crate::answer::content(""))
        );
        assert_eq!(round.ended(), Vec::<String>::new());
        assert_eq!((laid(root.path()), restarts()), (None, 0));

        let (root, _groups, round) = round_on(Vec::new());
        for id in ["exhaustion:fork_bomb", "exhaustion:log_flood"] {
            let answered = round.ask(&claim(id, "attack"), |_| {
                // Made with the journal off the console, journald started
                // again once to read it.
                assert_eq!(laid(root.path()).as_deref(), Some(text));
                assert_eq!(restarts(), 1);
                Answer::Ok(crate::answer::content(""))
            });
            assert_eq!(answered, Answer::Ok(crate::answer::content("")));
        }
        assert_eq!(
            round.ended(),
            [
                "TESTD console the journal was off the console for the attack round \
              (measurement 0491)"
            ]
        );
        assert_eq!((laid(root.path()), restarts()), (None, 2));

        let (root, _groups, round) = round_on(vec![("systemctl restart", false, "Job failed.\n")]);
        let answered = round.ask(&claim("exhaustion:fork_bomb", "attack"), |_| {
            Answer::Ok(crate::answer::content(""))
        });
        assert_eq!(answered, Answer::Ok(crate::answer::content("")));
        assert_eq!(
            round.ended(),
            [
                "TESTD console failed\tthe journal was not taken off the console for the \
                 attack round: journald did not start again: Job failed.",
                "TESTD console failed\tthe journal was not put back on the console after the \
                 attack round: journald did not start again: Job failed."
            ]
        );
        assert_eq!(laid(root.path()), None);
    }

    /// Verifies: REQ-BOOT-228. Technique: fault-injection, partition.
    /// Oracle: specification.
    #[test]
    fn a_drop_in_not_laid_or_gone_at_the_end_is_said_and_each_line_reaches_the_console() {
        // Partitions: a root whose folders cannot be made -- the attack made
        // all the same, and why it was neither taken off nor put back said;
        // a drop-in gone by the round's end -- nothing to put back, journald
        // not started again for it; the lines said, each in turn, as the
        // daemon says them on the console.
        let made = |root: &std::path::Path| {
            ASKED.with_borrow_mut(|asked| *asked = (Vec::new(), Vec::new()));
            let groups = tempfile::tempdir().expect("a folder of the machine's groups");
            let round = Round::run_by(STOOD_IN, groups.path().to_owned(), root.to_owned());
            let answered = round.ask(&claim("exhaustion:fork_bomb", "attack"), |_| {
                Answer::Ok(crate::answer::content(""))
            });
            assert_eq!(answered, Answer::Ok(crate::answer::content("")));
            (groups, round)
        };
        let restarts = || {
            ASKED.with_borrow(|(asked, _)| {
                asked
                    .iter()
                    .filter(|(run, _)| run == "systemctl restart systemd-journald.service")
                    .count()
            })
        };
        let drop_in = "run/systemd/journald.conf.d/60-atomos-attack-round.conf";

        let folder = tempfile::tempdir().expect("a folder");
        let root = folder.path().join("a file");
        std::fs::write(&root, "").expect("written");
        let (_groups, round) = made(&root);
        let file = root.join(drop_in);
        assert_eq!(
            round.ended(),
            [
                format!(
                    "TESTD console failed\tthe journal was not taken off the console for the \
                     attack round: {}: Not a directory (os error 20)",
                    file.display()
                ),
                format!(
                    "TESTD console failed\tthe journal was not put back on the console after the \
                     attack round: {}: Not a directory (os error 20)",
                    file.display()
                ),
            ]
        );
        assert_eq!(restarts(), 0);

        let root = tempfile::tempdir().expect("a root of the machine's");
        let (_groups, round) = made(root.path());
        std::fs::remove_file(root.path().join(drop_in)).expect("taken away");
        let heard = RefCell::new(Vec::new());
        round.ended_said(&|line| heard.borrow_mut().push(line.to_owned()));
        assert_eq!(
            heard.into_inner(),
            [
                "TESTD console the journal was off the console for the attack round \
                 (measurement 0491)"
            ]
        );
        assert_eq!(restarts(), 1);
    }
}
