// SPDX-License-Identifier: Apache-2.0

//! `exhaustion:out_of_memory`, the attack, asked by the daemon itself
//! (decision 0354; speed-r8): the machine's memory taken whole by root's
//! own hog ([`crate::shortfall`]) until the kernel's out-of-memory killer
//! has ended every process it may, and never one of the protected list.
//! It was a script its claim ran by a shell; the fence of shell claims
//! (D-20261227-1526-3) allows no new one, so the claim runs this by a
//! direct argv.
//!
//! `out-of-memory [--ssh <unit> <port> <within>] <hog-seconds> <pace>
//! <decoy-weight> <decoy-mebibytes> <back-within> -- <kept unit>...`:
//!
//! 1. it stands out of the killer's reach itself, and reads where the
//!    journal stands, each kept unit's main process and restarts, the
//!    services that run, and the kernel's count of its kills; it turns the
//!    kernel's list of tasks at each kill off (`vm.oom_dump_tasks`);
//! 2. it starts a decoy at `<decoy-weight>`, holding `<decoy-mebibytes>`,
//!    and the hog beside it, each in a scope of its own under the root of
//!    the machine's groups, and waits for the hog's end;
//! 3. it judges: each kept unit has the same main process and no restart
//!    more; the killer ended something; the hog ended well; the decoy by
//!    the killer's `SIGKILL`; with `--ssh`, the unit is active and a
//!    login's key exchange is answered within `<within>` seconds;
//! 4. however it ends, it gives the kernel's list back, ends the decoy
//!    and starts again every service that ran before and does not now,
//!    `<back-within>` seconds at the most.
//!
//! What the kernel ended, and what the hog said, are said on its lines;
//! a failure's line says why, and it ends 1.

use std::io::Read as _;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_systemd_client::unit::ActiveState;

use crate::answer::{Running, ran_once, start, talk_to};
use crate::journal::{JOURNALCTL, PAUSE};

/// The daemon's word for [`out_of_memory`].
pub(crate) const OUT_OF_MEMORY: &str = "out-of-memory";

/// The weight the attack and its hog stand at: out of the killer's reach.
const OUT_OF_REACH: i16 = atomos_program_manifest::OUT_OF_REACH;

/// The daemon itself, as the image lays it.
const TESTD: &str = atomos_programs::TESTD.path;

/// The kernel's switch of its list of tasks at each kill.
const DUMPED_TASKS: &str = "/proc/sys/vm/oom_dump_tasks";

/// How long the decoy and the hog are given to stand at their weights.
const STANDING: Duration = Duration::from_secs(10);

/// How long a call of the manager's, or a read of the journal, is given.
const ASKED: Duration = Duration::from_secs(10);

/// What the attack is told.
#[derive(Debug, PartialEq, Eq)]
struct Told {
    /// The SSH server's unit, its port and how long a login is waited for
    /// once the hog let go, where the machine runs one.
    ssh: Option<(String, u16, u32)>,
    /// How long the hog takes memory at the most, in seconds.
    hog_seconds: u32,
    /// Its pace, in mebibytes a second.
    pace: u32,
    /// The decoy's weight.
    decoy_weight: i16,
    /// What the decoy holds, in mebibytes.
    decoy_mebibytes: u32,
    /// How long the services that ran before are given to run again.
    back_within: u32,
    /// The protected list's units, each of which must keep its run.
    kept: Vec<String>,
}

/// What `arguments` tell the attack, or why they tell nothing.
fn told(arguments: &[String]) -> Result<Told, String> {
    let number = |word: &String| {
        word.parse::<u32>()
            .ok()
            .filter(|number| *number > 0)
            .ok_or_else(|| format!("{word} is no number above nought"))
    };
    let (ssh, rest) = match arguments {
        [flag, unit, port, within, rest @ ..] if flag == "--ssh" => (
            Some((
                unit.clone(),
                port.parse().map_err(|_| format!("{port} is no port"))?,
                number(within)?,
            )),
            rest,
        ),
        rest => (None, rest),
    };
    let [hog, pace, weight, mebibytes, back, separator, kept @ ..] = rest else {
        return Err(
            "told the hog's seconds and pace, the decoy's weight and mebibytes, how long \
                    the services are given back, and after -- the kept units"
                .to_owned(),
        );
    };
    if separator != "--" || kept.is_empty() {
        return Err("told no kept unit after --".to_owned());
    }
    Ok(Told {
        ssh,
        hog_seconds: number(hog)?,
        pace: number(pace)?,
        decoy_weight: weight
            .parse::<i16>()
            .ok()
            .filter(|weight| (-1000..=1000).contains(weight))
            .ok_or_else(|| format!("{weight} is no weight"))?,
        decoy_mebibytes: number(mebibytes)?,
        back_within: number(back)?,
        kept: kept.to_vec(),
    })
}

/// A kept unit as it ran before the hog: its main process and restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Before {
    /// The unit.
    unit: String,
    /// Its main process.
    main: u32,
    /// How often its manager started it again.
    restarts: u32,
}

/// `unit`'s main process and restarts, as its manager says them.
fn run_of(unit: &str) -> Result<(u32, u32), String> {
    let main = crate::weights::main_of(unit)?;
    let restarts = crate::units::this_run(unit)?
        .service
        .map_or(0, |service| service.restarts);
    Ok((main, restarts))
}

/// The kept units whose run the hog changed, as a failure names them:
/// each with its main process then and now, and how often it was started
/// again.
fn lost(before: &[Before], now: &[(u32, u32)]) -> Vec<String> {
    before
        .iter()
        .zip(now)
        .filter(|(then, (main, restarts))| *main != then.main || *restarts != then.restarts)
        .map(|(then, (main, restarts))| {
            let main = if *main == 0 {
                "none".to_owned()
            } else {
                main.to_string()
            };
            format!(
                "{} (process {}, now {main}, started again {} times)",
                then.unit,
                then.main,
                restarts.saturating_sub(then.restarts)
            )
        })
        .collect()
}

/// The kernel's count of its out-of-memory kills (`oom_kill` of
/// `/proc/vmstat`).
fn struck() -> Result<u64, String> {
    let text = std::fs::read_to_string("/proc/vmstat").map_err(|error| {
        format!(
            "/proc/vmstat could not be read: {}",
            atomos_error::said(&error)
        )
    })?;
    counted(&text).ok_or_else(|| "/proc/vmstat says no oom_kill".to_owned())
}

/// The `oom_kill` count of `vmstat`'s text.
fn counted(vmstat: &str) -> Option<u64> {
    vmstat.lines().find_map(|line| {
        let (key, value) = line.split_once(' ')?;
        if key != "oom_kill" {
            return None;
        }
        value.trim().parse().ok()
    })
}

/// What the kernel's lines say it killed: `1234 (name)`, each in turn.
fn killed_in(lines: &str) -> Vec<String> {
    lines
        .lines()
        .filter_map(|line| {
            let after = line.split_once("Killed process ")?.1;
            let (pid, rest) = after.split_once(' ')?;
            let name = rest.strip_prefix('(')?.split_once(')')?.0;
            pid.parse::<u32>().ok()?;
            Some(format!("{pid} ({name})"))
        })
        .collect()
}

/// The services that run, by their units' names.
fn running_services() -> Result<Vec<String>, String> {
    let ran = ran_once(
        &[
            "systemctl",
            "list-units",
            "--type=service",
            "--state=running",
            "--plain",
            "--no-legend",
            "--full",
        ],
        ASKED,
    )
    .map_err(|unran| unran.to_string())?;
    Ok(ran
        .printed
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect())
}

/// Whether `pid` weighs `weight` within [`STANDING`].
fn stands_at(pid: u32, weight: i16) -> bool {
    let until = Instant::now() + STANDING;
    loop {
        let weighs = std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj"))
            .ok()
            .and_then(|text| text.trim().parse::<i16>().ok());
        if weighs == Some(weight) {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// What the attack restores however it ends: the kernel's list of tasks,
/// and every service that ran before and does not now, started again.
struct Restoring {
    /// What the kernel's switch said before.
    dumped: Option<String>,
    /// The services that ran before.
    running: Vec<String>,
    /// How long they are given to run again.
    back_within: u32,
}

impl Restoring {
    /// The restoring done: what it started again, said.
    #[expect(
        clippy::print_stdout,
        reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
    )]
    fn done(&self) {
        if let Some(dumped) = &self.dumped {
            let _ = std::fs::write(DUMPED_TASKS, dumped);
        }
        let back: Vec<&str> = self
            .running
            .iter()
            .filter(|unit| {
                !crate::units::this_run(unit).is_ok_and(|run| run.active == ActiveState::Active)
            })
            .map(String::as_str)
            .collect();
        if back.is_empty() {
            return;
        }
        println!("started again once the hog let go: {}", back.join(" "));
        let reset: Vec<&str> = ["systemctl", "reset-failed"]
            .into_iter()
            .chain(back.iter().copied())
            .collect();
        let _ = ran_once(&reset, ASKED);
        let started: Vec<&str> = ["systemctl", "start"]
            .into_iter()
            .chain(back.iter().copied())
            .collect();
        let _ = ran_once(&started, Duration::from_secs(self.back_within.into()));
    }
}

/// Whether a login's key exchange at `port` on the loopback is answered
/// within `within` seconds: the host key signed by its agent.
fn key_exchange_answered(port: u16, within: u32) -> bool {
    let until = Instant::now() + Duration::from_secs(within.into());
    let port = port.to_string();
    loop {
        let answered = ran_once(
            &[
                "ssh-keyscan",
                "-T",
                "5",
                "-t",
                "ed25519",
                "-p",
                &port,
                "127.0.0.1",
            ],
            ASKED,
        )
        .is_ok_and(|ran| ran.printed.contains(" ssh-ed25519 "));
        if answered {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The attack made and judged, `told` what to keep: what it found, or why
/// it fails.
fn attacked(told: &Told, restoring: &mut Restoring) -> Result<String, String> {
    std::fs::write("/proc/self/oom_score_adj", OUT_OF_REACH.to_string())
        .map_err(|_| "the claim could not take itself out of the killer's reach".to_owned())?;
    let cursor = crate::journal::cursor(JOURNALCTL, ASKED)
        .map_err(|why| format!("the journal's place before the hog could not be read: {why}"))?;
    let mut before = Vec::new();
    for unit in &told.kept {
        let (main, restarts) = run_of(unit)?;
        if main == 0 {
            return Err(format!(
                "{unit}, of the protected list, has no main process before the hog"
            ));
        }
        before.push(Before {
            unit: unit.clone(),
            main,
            restarts,
        });
    }
    restoring.running = running_services()?;
    restoring.dumped = Some(
        std::fs::read_to_string(DUMPED_TASKS)
            .map(|text| text.trim().to_owned())
            .map_err(|_| "the kernel's list of tasks at each kill could not be read".to_owned())?,
    );
    std::fs::write(DUMPED_TASKS, "0").map_err(|_| {
        "the kernel's list of tasks at each kill could not be turned off".to_owned()
    })?;
    let struck_was = struck()?;
    let (weight, mebibytes) = (
        told.decoy_weight.to_string(),
        told.decoy_mebibytes.to_string(),
    );
    let mut decoy = start(&[
        "systemd-run",
        "--quiet",
        "--scope",
        "--collect",
        "--slice=-.slice",
        "--unit=atomos-layers-decoy",
        TESTD,
        "weighed",
        "--",
        &weight,
        TESTD,
        "fill-memory",
        "--held",
        &mebibytes,
    ])?;
    if !stands_at(decoy.id(), told.decoy_weight) {
        return Err(format!(
            "the decoy did not weigh {} within {STANDING:?}",
            told.decoy_weight
        ));
    }
    let (seconds, pace, decoy_pid) = (
        told.hog_seconds.to_string(),
        told.pace.to_string(),
        decoy.id().to_string(),
    );
    let mains: Vec<String> = before.iter().map(|then| then.main.to_string()).collect();
    let hog_argv: Vec<&str> = [
        "systemd-run",
        "--quiet",
        "--scope",
        "--collect",
        "--slice=-.slice",
        "--unit=atomos-layers-hog",
        TESTD,
        "take-memory",
        &seconds,
        &pace,
        &decoy_pid,
    ]
    .into_iter()
    .chain(mains.iter().map(String::as_str))
    .collect();
    let mut hog = talk_to(&hog_argv)?;
    if !stands_at(hog.id(), OUT_OF_REACH) {
        return Err(format!(
            "the hog did not stand out of the killer's reach within {STANDING:?}"
        ));
    }
    let mut took_said = String::new();
    if let Some(mut output) = hog.output() {
        let _ = output.read_to_string(&mut took_said);
    }
    let took = hog.waited(Duration::from_secs(u64::from(told.hog_seconds) + 20));
    let took_said = took_said.trim().to_owned();
    let took_said = if took_said.is_empty() {
        "nothing".to_owned()
    } else {
        took_said
    };
    let decoyed = ended_by(&mut decoy);
    let struck_now = struck()?;
    let ended = crate::journal::read_whole(
        &[
            JOURNALCTL,
            "-k",
            "-o",
            "cat",
            "--no-pager",
            &format!("--after-cursor={cursor}"),
        ],
        ASKED,
        PAUSE,
    )
    .map(|ran| killed_in(&ran.printed).join(", "))
    .unwrap_or_default();
    let mut said = vec![format!(
        "the kernel's killer ended {} processes beside root's hog: {ended}; the hog said: \
         {took_said}",
        struck_now.saturating_sub(struck_was)
    )];
    let mut now = Vec::new();
    for then in &before {
        now.push(run_of(&then.unit).unwrap_or((0, then.restarts)));
    }
    let lost = lost(&before, &now);
    if !lost.is_empty() {
        return Err(format!(
            "the kernel's killer ended what the protected list keeps: {}; it ended: {ended}; \
             {took_said}",
            lost.join(", ")
        ));
    }
    if struck_now <= struck_was {
        return Err(format!(
            "the kernel's killer ended nothing: the shortage the claim is about never came; \
             {took_said}"
        ));
    }
    match took {
        Some(exit) if exit.success() => {}
        Some(exit) => return Err(format!("the hog ended by {exit}: {took_said}")),
        None => return Err(format!("the hog did not end: {took_said}")),
    }
    if !decoyed.contains("SIGKILL") {
        return Err(format!(
            "the decoy ended by {decoyed}, not by the killer's SIGKILL: {took_said}"
        ));
    }
    if let Some((unit, port, within)) = &told.ssh {
        let active =
            crate::units::this_run(unit).is_ok_and(|run| run.active == ActiveState::Active);
        if !active {
            return Err(format!(
                "{unit} is not active once the hog let go: {took_said}"
            ));
        }
        if !key_exchange_answered(*port, *within) {
            return Err(format!(
                "no login's key exchange was answered within {within} s of the hog's end: \
                 {took_said}"
            ));
        }
    }
    said.push(format!(
        "the protected list's services kept their runs while the kernel's killer ended what it \
         took before the decoy: {took_said}"
    ));
    Ok(said.join("\n"))
}

/// How the decoy ended, said: `signal: 9 (SIGKILL)` where the killer ended
/// it. One still running is ended now, and said so.
fn ended_by(decoy: &mut Running) -> String {
    decoy
        .ended()
        .unwrap_or_else(|| "nothing: it still ran, and was ended".to_owned())
}

/// `out-of-memory`: the attack made, judged and restored, said on its
/// lines.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn out_of_memory(arguments: &[String]) -> ExitCode {
    let told = match told(arguments) {
        Ok(told) => told,
        Err(why) => return crate::program::exited(OUT_OF_MEMORY, Err(why)),
    };
    let mut restoring = Restoring {
        dumped: None,
        running: Vec::new(),
        back_within: told.back_within,
    };
    let came = attacked(&told, &mut restoring);
    restoring.done();
    match came {
        Ok(said) => {
            println!("{said}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            println!("{why}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Before, Told, counted, killed_in, lost, told};

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    /// Verifies: decision 0354 (the attack's words). Technique: partition
    /// of the words told -- with and without SSH, no kept unit, a number of
    /// nought, a weight out of proc(5)'s range. Oracle: the words the claim
    /// writes are read as written, anything else refused.
    #[test]
    fn the_attack_reads_the_words_its_claim_writes_and_refuses_others() {
        assert_eq!(
            told(&words(
                "--ssh ssh.service 22 60 150 512 -999 64 90 -- systemd-logind.service dbus.service"
            )),
            Ok(Told {
                ssh: Some(("ssh.service".to_owned(), 22, 60)),
                hog_seconds: 150,
                pace: 512,
                decoy_weight: -999,
                decoy_mebibytes: 64,
                back_within: 90,
                kept: vec![
                    "systemd-logind.service".to_owned(),
                    "dbus.service".to_owned()
                ],
            })
        );
        assert_eq!(
            told(&words("150 512 -999 64 90 -- systemd-logind.service")).map(|told| told.ssh),
            Ok(None)
        );
        assert!(told(&words("150 512 -999 64 90 --")).is_err());
        assert!(told(&words("0 512 -999 64 90 -- a.service")).is_err());
        assert!(told(&words("150 512 -1001 64 90 -- a.service")).is_err());
        assert!(told(&words("150 512 -999 64 90 a.service")).is_err());
    }

    /// Verifies: decision 0354 (the protected list kept). Technique:
    /// equivalence classes of a kept unit after the hog -- the same run, a
    /// new main process, a restart, none running. Oracle: a unit is lost
    /// where its main process or its restarts changed, and named so.
    #[test]
    fn a_kept_unit_is_lost_where_its_main_process_or_its_restarts_changed() {
        let before = [
            Before {
                unit: "systemd-logind.service".to_owned(),
                main: 310,
                restarts: 0,
            },
            Before {
                unit: "dbus.service".to_owned(),
                main: 400,
                restarts: 1,
            },
        ];
        assert!(lost(&before, &[(310, 0), (400, 1)]).is_empty());
        assert_eq!(
            lost(&before, &[(311, 1), (400, 1)]),
            ["systemd-logind.service (process 310, now 311, started again 1 times)"]
        );
        assert_eq!(
            lost(&before, &[(310, 0), (0, 1)]),
            ["dbus.service (process 400, now none, started again 0 times)"]
        );
    }

    /// Verifies: decision 0354 (what the kernel says). Technique: examples
    /// of the kernel's lines and of `/proc/vmstat`. Oracle: each `Killed
    /// process` line's process and name, in turn; the `oom_kill` count.
    #[test]
    fn the_kernel_s_kills_are_read_from_its_lines_and_its_count() {
        let lines = "Out of memory: Killed process 1234 (chromium) total-vm:1kB, anon-rss:1kB\n\
                     oom_reaper: reaped process 1234 (chromium)\n\
                     Out of memory: Killed process 77 (atomos-testd) total-vm:1kB\n";
        assert_eq!(killed_in(lines), ["1234 (chromium)", "77 (atomos-testd)"]);
        assert_eq!(counted("pgfault 5\noom_kill 3\n"), Some(3));
        assert_eq!(counted("pgfault 5\n"), None);
    }
}
