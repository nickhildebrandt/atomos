// SPDX-License-Identifier: Apache-2.0

//! Units a claim's breaker stops, held stopped while the claim is asked,
//! and started again (docs/boot/testd.md, "How each claim is broken";
//! atomos-config's `expectations::Stopped`).
//!
//! A stop alone does not last. systemd starts a stopped unit again for any
//! start job that pulls it in: a unit that wants, requires or upholds it, a
//! name on the bus it is activated by, its socket, its path unit, its timer.
//! On 2026-12-24 and 2026-12-25 the compressed swap was started again 12 to
//! 40 ms after its breaker's stop, and its claim held while it was broken.
//!
//! So each unit is held before it is stopped, by a drop-in over it,
//! `/run/systemd/system/<unit>.d/atomos-held.conf` -- a copy of the test
//! image's, which the build writes as it writes the daemon's own unit --
//! whose one condition is that the copy itself is not there: systemd skips every
//! start of the unit while it is, whoever asks, and says so in the journal
//! (`<unit> - <its description> skipped, unmet condition check
//! ConditionPathExists=!...`). Not
//! systemd's runtime mask, `systemctl mask --runtime`: it is a link under
//! `/run/systemd/system`, which a unit of the same name under `/etc` --
//! where atomos's own units are -- overrides, so that the mask is made and
//! holds nothing; and a unit whose own file is under `/run` cannot be
//! masked there at all. A drop-in is read for a unit wherever its file
//! lies, of an instance of a template, a transient unit and a generator's
//! unit alike (measurement 0392). Held, the drop-in is shown read --
//! systemd lists it among the unit's drop-ins -- before the unit is
//! stopped; released, it is shown gone from that list once the unit is
//! started again: no hold is left for the claims asked after it.
//!
//! A socket, a path unit or a timer that triggers a held unit stays as it
//! was; each start it asks for while the unit is held is skipped, and a
//! socket or a path unit asked often enough fails at its trigger limit and
//! does not listen again by itself. So those active when the hold was laid
//! are started again with the units it is released from.
//!
//! Where a claim held while its units were held stopped, the daemon says
//! what the manager said since it held them -- each of their lines, and the
//! starts of every other unit -- from the journal: what started one again,
//! or asked to, where something did.

use std::path::{Path, PathBuf};

use atomos_error::said;

use crate::answer;

/// The name of the daemon's drop-in over a unit it holds stopped: read after
/// the image's numbered drop-ins (`10-atomos.conf`). No drop-in the image
/// lays after it -- a measured image's `atomos-.service.d/
/// atomos-measurement.conf`, a breaker's `zz-atomos-broken.conf` -- resets
/// a `Condition...=`, which would undo the hold.
const NAME: &str = "atomos-held.conf";

/// How many of the manager's lines a claim that held while broken is said
/// with at most: the stop, the starts that pulled a unit in, the unit's own
/// skips or start.
const SAID_AT_MOST: usize = 16;

/// How many starts of other units just before each line of a held unit's
/// are said with it: the start that pulled it in is the last of them.
const BESIDE: usize = 3;

/// The `MESSAGE_ID` systemd says a unit's start with (`SD_MESSAGE_UNIT_STARTING`,
/// sd-messages.h).
const STARTING: &str = "7d4958e842da4a758f6c1cdc7b36dcc5";

/// The manager a breaker's units are held, stopped and started by, and the
/// journal its words are read from.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Units<'a> {
    /// `systemctl`, as root speaks to PID 1.
    pub(crate) systemctl: &'a str,
    /// Where the manager reads the drop-ins laid at runtime.
    pub(crate) runtime: &'a str,
    /// The drop-in that holds a unit, which the daemon copies over it.
    pub(crate) drop_in: &'a str,
    /// `journalctl`.
    pub(crate) journalctl: &'a str,
}

/// The machine's: `/run/systemd/system`, and the test image's drop-in, which
/// the build writes (atomos-test-image's `layer::HELD_STOPPED`): its one
/// condition, `ConditionPathExists=!/run/systemd/system/%n.d/atomos-held.conf`,
/// is that its copy over the unit `%n` is not there.
pub(crate) const MACHINE: Units<'static> = Units {
    systemctl: "systemctl",
    runtime: "/run/systemd/system",
    drop_in: "/usr/lib/atomos/held-stopped.conf",
    journalctl: "journalctl",
};

/// A breaker's units, as the breakers file says them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stopped {
    /// The units, as systemd names them.
    pub(crate) units: Vec<String>,
    /// How they are stopped once held.
    pub(crate) stop: Stop,
}

/// How a breaker's units are stopped once they are held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    /// By systemd, with the units that require them: `stopped`.
    WithWhatRequiresThem,
    /// By systemd, the units that require them left running:
    /// `stopped-alone`.
    Alone,
    /// By the module's script, run after the hold: `stopped-by-script`.
    ByTheScript,
}

/// A unit's drop-in laid by the daemon: its file, and its directory where
/// the daemon made it.
#[derive(Debug)]
struct Laid {
    unit: String,
    file: PathBuf,
    made: Option<PathBuf>,
}

/// Units held stopped: what releases them, the units that trigger them
/// and were active when they were held, the units their stop took with
/// them that were active, and where the journal stood before they were
/// held.
#[derive(Debug)]
pub(crate) struct Held {
    units: Vec<String>,
    laid: Vec<Laid>,
    triggers: Vec<String>,
    /// The active units a stop by systemd takes with the held ones
    /// ([`active_dependents`]): started again as they are released.
    dependents: Vec<String>,
    /// The journal's cursor before, or why it could not be read.
    cursor: Result<String, String>,
}

/// `argv` run as every command the daemon runs is, however it ended: why
/// not, where it could not be run.
fn ran(argv: &[&str]) -> Result<answer::Ran, String> {
    answer::output_within(argv, answer::PATIENCE)
        .map_err(|why| format!("{} could not be run: {why}", argv.join(" ")))
}

/// `argv` run: what it printed, or why not, where it failed.
fn run(argv: &[&str]) -> Result<String, String> {
    let ran = ran(argv)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!("{} failed: {}", argv.join(" "), ran.said.trim()))
    }
}

/// The drop-in that holds `unit`, under `runtime`.
fn drop_in(runtime: &str, unit: &str) -> (PathBuf, PathBuf) {
    let directory = Path::new(runtime).join(format!("{unit}.d"));
    let file = directory.join(NAME);
    (directory, file)
}

/// The drop-ins systemd read for `unit`, as it lists them.
fn read_drop_ins(units: Units<'_>, unit: &str) -> Result<String, String> {
    run(&[
        units.systemctl,
        "show",
        "--property=DropInPaths",
        "--value",
        "--",
        unit,
    ])
}

/// Hold `stopped`'s units and stop them: what releases them, or why not --
/// whatever was laid taken away again and the units started, so that
/// nothing is left half held.
pub(crate) fn held(stopped: &Stopped, units: Units<'_>) -> Result<Held, String> {
    let cursor = crate::journal::cursor(units.journalctl, answer::PATIENCE);
    let mut held = Held {
        units: stopped.units.clone(),
        laid: Vec::new(),
        triggers: Vec::new(),
        dependents: Vec::new(),
        cursor,
    };
    match hold(stopped.stop, units, &mut held) {
        Ok(()) => Ok(held),
        Err(why) => {
            let released = held.released(units).map_or_else(
                |why| format!("and releasing them: {why}"),
                |()| "they are released and started again".to_owned(),
            );
            Err(format!("{why}; {released}"))
        }
    }
}

/// Lay a drop-in over each of `held`'s units -- each recorded in it as it
/// is -- have systemd read them, show each read, record the active units
/// that trigger them, and stop the units as `stop` says.
fn hold(stop: Stop, units: Units<'_>, held: &mut Held) -> Result<(), String> {
    held.units = primary_names(&held.units, units)?;
    let laid = &mut held.laid;
    for unit in &held.units {
        let (directory, file) = drop_in(units.runtime, unit);
        let made = (!directory.exists()).then(|| directory.clone());
        std::fs::create_dir_all(&directory)
            .map_err(|error| format!("{}: {}", directory.display(), said(&error)))?;
        // Recorded before it is copied: a copy that fails is taken away
        // with the directory made for it.
        laid.push(Laid {
            unit: unit.clone(),
            file: file.clone(),
            made,
        });
        std::fs::copy(units.drop_in, &file)
            .map_err(|error| format!("{}: {}", file.display(), said(&error)))?;
    }
    run(&[units.systemctl, "daemon-reload"])?;
    for each in laid.iter() {
        let read = read_drop_ins(units, &each.unit)?;
        if !read
            .split_whitespace()
            .any(|path| Path::new(path) == each.file)
        {
            return Err(format!(
                "{} is not held: systemd read no {} for it, only: {}",
                each.unit,
                each.file.display(),
                read.trim()
            ));
        }
    }
    held.triggers = active_triggers(&held.units, units)?;
    let mut argv = vec![units.systemctl, "stop"];
    match stop {
        Stop::WithWhatRequiresThem => {
            held.dependents = active_dependents(&held.units, &held.triggers, units)?;
        }
        Stop::Alone => argv.push("--job-mode=ignore-dependencies"),
        Stop::ByTheScript => return Ok(()),
    }
    argv.push("--");
    argv.extend(held.units.iter().map(String::as_str));
    if run(&argv).is_ok() {
        return Ok(());
    }
    // A start queued while the stop ran -- by the bus, as a unit's name on
    // it vanished with its process, or by its socket -- replaces the stop
    // (`Job for <unit> canceled.`): the drop-in's condition is tested when
    // a start runs, not when it is queued. Asked again, nothing replaces
    // the stop: the start queued is skipped, and so is every one after.
    run(&argv).map(|_| ())
}

/// Each of `named` by the name systemd keeps its unit under, each once: an
/// alias's unit by its own -- Debian's `sshd.service` is `ssh.service` --
/// which `%n` in the drop-in's condition expands to, so that the drop-in is
/// laid where its condition looks.
fn primary_names(named: &[String], units: Units<'_>) -> Result<Vec<String>, String> {
    let mut ids: Vec<String> = Vec::new();
    for name in named {
        let shown = run(&[
            units.systemctl,
            "show",
            "--property=Id",
            "--value",
            "--",
            name,
        ])?;
        let id = shown.trim();
        if id.is_empty() {
            return Err(format!("systemd names no unit {name}"));
        }
        if !ids.iter().any(|known| known == id) {
            ids.push(id.to_owned());
        }
    }
    Ok(ids)
}

/// The units a stop of `held` by systemd takes with it, and are active,
/// each once: those that require one of them, need it there, are bound to
/// it or part of it (`RequiredBy=`, `RequisiteOf=`, `BoundBy=`,
/// `ConsistsOf=`, systemd.unit(5)), and in turn those of these -- none of
/// `held` itself, nor of its `triggers`, which are started again anyway.
/// A breaker that stopped the barrier before the pools took the journal's
/// flush with it, and the flush, never started again, left journald off
/// the pool for the rest of the round: what it wrote then was a journal in
/// memory, which a flood of lines emptied (open-reds bc1cd99fdb).
fn active_dependents(
    held: &[String],
    triggers: &[String],
    units: Units<'_>,
) -> Result<Vec<String>, String> {
    let mut found: Vec<String> = Vec::new();
    let mut next: Vec<String> = held.to_vec();
    while let Some(unit) = next.pop() {
        let by = run(&[
            units.systemctl,
            "show",
            "--property=RequiredBy",
            "--property=RequisiteOf",
            "--property=BoundBy",
            "--property=ConsistsOf",
            "--value",
            "--",
            &unit,
        ])?;
        for dependent in by.split_whitespace() {
            if !held
                .iter()
                .chain(triggers)
                .chain(&found)
                .any(|named| named == dependent)
            {
                found.push(dependent.to_owned());
                next.push(dependent.to_owned());
            }
        }
    }
    only_active(found, units)
}

/// The units that trigger any of `held` -- its socket, path unit or timer
/// -- and are active, each once: none of `held` itself.
fn active_triggers(held: &[String], units: Units<'_>) -> Result<Vec<String>, String> {
    let mut triggers: Vec<String> = Vec::new();
    for unit in held {
        let by = run(&[
            units.systemctl,
            "show",
            "--property=TriggeredBy",
            "--value",
            "--",
            unit,
        ])?;
        for trigger in by.split_whitespace() {
            if !held.iter().chain(&triggers).any(|named| named == trigger) {
                triggers.push(trigger.to_owned());
            }
        }
    }
    only_active(triggers, units)
}

/// Of `named`, the units systemd says are active, in their order: none
/// asked where there are none.
fn only_active(named: Vec<String>, units: Units<'_>) -> Result<Vec<String>, String> {
    if named.is_empty() {
        return Ok(named);
    }
    // One state a line, in the order asked; not active is no failure here.
    let mut argv = vec![units.systemctl, "is-active", "--"];
    argv.extend(named.iter().map(String::as_str));
    let states = ran(&argv)?.printed;
    let states: Vec<&str> = states.lines().collect();
    if states.len() != named.len() {
        return Err(format!(
            "{} said {} states of {} units: {}",
            argv.join(" "),
            states.len(),
            named.len(),
            states.join(" ")
        ));
    }
    Ok(named
        .iter()
        .zip(states)
        .filter(|(_, state)| *state == "active")
        .map(|(unit, _)| unit.clone())
        .collect())
}

impl Held {
    /// Take the drop-ins away, have systemd read the units without them,
    /// start the units again with their triggers that were active and what
    /// their stop took with them ([`active_dependents`]), and
    /// show that systemd lists none of the drop-ins any more: why not, each
    /// step taken all the same. A directory the daemon made that holds
    /// another's drop-in since is left with it.
    pub(crate) fn released(&self, units: Units<'_>) -> Result<(), String> {
        let mut why = Vec::new();
        for laid in &self.laid {
            if let Err(error) = std::fs::remove_file(&laid.file) {
                why.push(format!("{}: {}", laid.file.display(), said(&error)));
            }
            if let Some(directory) = &laid.made
                && let Err(error) = std::fs::remove_dir(directory)
                && !atomos_syscall_process::Errno::says_directory_not_empty(&error)
            {
                why.push(format!("{}: {}", directory.display(), said(&error)));
            }
        }
        let reloaded = run(&[units.systemctl, "daemon-reload"]);
        let mut argv = vec![units.systemctl, "start", "--"];
        argv.extend(
            self.units
                .iter()
                .chain(&self.triggers)
                .chain(&self.dependents)
                .map(String::as_str),
        );
        why.extend(reloaded.err());
        why.extend(run(&argv).err());
        for laid in &self.laid {
            match read_drop_ins(units, &laid.unit) {
                Ok(read)
                    if read
                        .split_whitespace()
                        .any(|path| Path::new(path) == laid.file) =>
                {
                    why.push(format!("{} is still held: {}", laid.unit, read.trim()));
                }
                Ok(_) => {}
                Err(error) => why.push(error),
            }
        }
        if why.is_empty() {
            Ok(())
        } else {
            Err(why.join("; "))
        }
    }

    /// What the manager said since the units were held, read from the
    /// journal: each of their lines and every other unit's start, at the
    /// boot's time of each -- or that it said nothing of them.
    pub(crate) fn said(&self, units: Units<'_>) -> String {
        let cursor = match &self.cursor {
            Ok(cursor) => cursor,
            Err(why) => return format!("the journal could not be read: {why}"),
        };
        let after = format!("--after-cursor={cursor}");
        let argv = [
            units.journalctl,
            "--quiet",
            &after,
            "--output=json",
            "_PID=1",
        ];
        let read = match answer::output_within(&argv, answer::PATIENCE) {
            Ok(ran) if ran.worked && ran.whole => ran.printed,
            Ok(ran) => {
                return format!(
                    "the journal could not be read: {}",
                    answer::shorten(ran.said.trim())
                );
            }
            Err(why) => return format!("the journal could not be read: {why}"),
        };
        let (ours, others) = excerpt(
            read.lines()
                .filter_map(|line| atomos_json::from_str::<atomos_json::Value>(line).ok())
                .filter_map(|entry| self.of_interest(&entry)),
        );
        let named = self.units.join(" ");
        let (it, was) = if self.units.len() == 1 {
            ("it", "was")
        } else {
            ("they", "were")
        };
        if !ours.is_empty() {
            return format!(
                "since {named} {was} held, the manager said: {}",
                ours.join("; ")
            );
        }
        if others.is_empty() {
            return format!("the manager said nothing of {named} since {it} {was} held");
        }
        format!(
            "the manager said nothing of {named} since {it} {was} held, and started: {}",
            others.join("; ")
        )
    }

    /// `entry` of PID 1's as it is said, and whether it is of one of the
    /// units: a line of one of them, or another unit's start -- none of any
    /// other.
    fn of_interest(&self, entry: &atomos_json::Value) -> Option<(bool, String)> {
        let unit = entry.get("UNIT").map(crate::journal::message)?;
        let ours = self.units.contains(&unit);
        let starting = entry
            .get("MESSAGE_ID")
            .is_some_and(|id| crate::journal::message(id) == STARTING);
        if !ours && !starting {
            return None;
        }
        let at = entry
            .get("__MONOTONIC_TIMESTAMP")
            .map(crate::journal::message)
            .and_then(|micros| micros.parse::<u64>().ok())
            .map_or_else(
                || "at an unknown time".to_owned(),
                |micros| {
                    format!(
                        "at {}.{:03} s",
                        micros / 1_000_000,
                        micros % 1_000_000 / 1_000
                    )
                },
            );
        let message = entry
            .get("MESSAGE")
            .map_or_else(String::new, crate::journal::message);
        Some((ours, format!("{at}, {unit}: {message}")))
    }
}

/// Of the manager's `lines`, each marked whether it is a held unit's: each
/// of those with the [`BESIDE`] other starts just before it -- or, where
/// there are none of those, the first other starts -- [`SAID_AT_MOST`] at
/// most.
fn excerpt(lines: impl Iterator<Item = (bool, String)>) -> (Vec<String>, Vec<String>) {
    let mut ours = Vec::new();
    let mut first = Vec::new();
    let mut before = std::collections::VecDeque::new();
    for (of_ours, line) in lines {
        if of_ours {
            ours.extend(before.drain(..));
            ours.push(line);
        } else {
            if first.len() < SAID_AT_MOST {
                first.push(line.clone());
            }
            before.push_back(line);
            if before.len() > BESIDE {
                before.pop_front();
            }
        }
    }
    ours.truncate(SAID_AT_MOST);
    (ours, first)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use super::{Held, NAME, Stop, Stopped, Units, held};
    use Shown::{Failing, Kept, Unread};

    /// What a stand-in manager's `show` lists of a unit's drop-ins.
    #[derive(Clone, Copy)]
    pub(crate) enum Shown {
        /// Those under the test's runtime directory, as systemd reads them.
        Read,
        /// None: a manager that did not read them.
        Unread,
        /// The daemon's own, there or not: one that never forgets it.
        Kept,
        /// Nothing, and a failure.
        Failing,
    }

    /// A manager and journal of a test's own: `systemctl` a script that
    /// records each call, answers `show` of drop-ins as [`Shown`] says, of
    /// triggers as [`StandIn::triggered`] does and of a unit's name as
    /// [`StandIn::named`] does -- its own, where that says none -- says each
    /// unit active but those marked [`StandIn::inactive`], marks each unit
    /// it stops as stopped ([`StandIn::stopped`]) and takes the mark away
    /// as it starts it -- and refuses to stop `refused.service` and to start
    /// `unstartable.service`, and fails the first stop of `canceled.service`
    /// as a start that replaced it does -- and `journalctl` one that says a
    /// cursor and
    /// the lines it is given; and a drop-in of the test's own to copy,
    /// [`DROP_IN`].
    pub(crate) struct StandIn {
        pub(crate) directory: tempfile::TempDir,
        systemctl: String,
        runtime: String,
        drop_in: String,
        journalctl: String,
    }

    /// What a stand-in's drop-in says.
    pub(crate) const DROP_IN: &str = "[Unit]\nConditionPathExists=!held\n";

    impl StandIn {
        /// A manager that reads every drop-in, and a journal that holds
        /// `journal`, a JSON object a line.
        pub(crate) fn reading(journal: &str) -> Self {
            Self::new(journal, Shown::Read)
        }

        /// A manager whose `show` lists drop-ins as `shown`, and an empty
        /// journal.
        pub(crate) fn showing(shown: Shown) -> Self {
            Self::new("", shown)
        }

        fn new(journal: &str, shown: Shown) -> Self {
            let directory = tempfile::Builder::new()
                .prefix("atomos-testd-held-")
                .tempdir()
                .expect("a directory of the test's own");
            let at = directory.path();
            let runtime = at.join("system");
            std::fs::create_dir(&runtime).expect("its runtime directory");
            let calls = at.join("calls");
            let shown = match shown {
                Shown::Read => format!(
                    "for f in {}/\"$5\".d/*.conf; do [ -e \"$f\" ] && printf '%s ' \"$f\"; done; \
                     echo",
                    runtime.display()
                ),
                Shown::Unread => "echo".to_owned(),
                Shown::Kept => format!("echo {}/\"$5\".d/{NAME}", runtime.display()),
                Shown::Failing => "echo 'Failed to connect to bus' >&2; exit 1".to_owned(),
            };
            let systemctl = at.join("systemctl");
            atomos_testkit::executable::write(
                &systemctl,
                format!(
                    "#!/bin/sh\necho \"$*\" >> {calls}\ncase \"$1\" in\n\
                     show) case \"$2\" in --property=TriggeredBy) \
                     cat {at}/triggers-\"$5\" 2>/dev/null; echo ;; \
                     --property=RequiredBy) for last; do :; done; \
                     cat {at}/dependents-\"$last\" 2>/dev/null; echo ;; \
                     --property=Id) if [ -e {at}/id-\"$5\" ]; then cat {at}/id-\"$5\"; \
                     else echo \"$5\"; fi ;; *) {shown} ;; esac ;;\n\
                     is-active) shift 2; for unit; do if [ -e {at}/inactive-\"$unit\" ]; \
                     then echo inactive; else echo active; fi; done; exit 3 ;;\n\
                     stop) shift; [ \"$1\" = -- ] || shift; shift; for unit; do \
                     [ \"$unit\" != refused.service ] || \
                     {{ echo 'Failed to stop refused.service' >&2; exit 1; }}; \
                     [ \"$unit\" != canceled.service ] || [ -e {at}/canceled ] || \
                     {{ touch {at}/canceled; \
                     echo 'Job for canceled.service canceled.' >&2; exit 1; }}; \
                     touch {at}/stopped-\"$unit\"; done ;;\n\
                     start) shift 2; for unit; do [ \"$unit\" != unstartable.service ] || \
                     {{ echo 'Failed to start unstartable.service' >&2; exit 1; }}; \
                     rm -f {at}/stopped-\"$unit\"; done ;;\n\
                     esac\n",
                    calls = calls.display(),
                    at = at.display(),
                ),
                0o755,
            );
            let drop_in = at.join("held-stopped.conf");
            std::fs::write(&drop_in, DROP_IN).expect("its drop-in");
            let journal_file = at.join("journal");
            std::fs::write(&journal_file, journal).expect("its journal");
            let journalctl = at.join("journalctl");
            atomos_testkit::executable::write(
                &journalctl,
                format!(
                    "#!/bin/sh\necho \"journalctl $*\" >> {calls}\ncase \"$*\" in\n\
                     *--show-cursor*) echo '-- cursor: s=before' ;;\n\
                     *) cat {} ;;\nesac\n",
                    journal_file.display(),
                    calls = calls.display(),
                ),
                0o755,
            );
            Self {
                systemctl: systemctl.display().to_string(),
                runtime: runtime.display().to_string(),
                drop_in: drop_in.display().to_string(),
                journalctl: journalctl.display().to_string(),
                directory,
            }
        }

        /// It, as the units a breaker is held by.
        pub(crate) fn units(&self) -> Units<'_> {
            Units {
                systemctl: &self.systemctl,
                runtime: &self.runtime,
                drop_in: &self.drop_in,
                journalctl: &self.journalctl,
            }
        }

        /// What it was asked, a call a line.
        pub(crate) fn calls(&self) -> Vec<String> {
            std::fs::read_to_string(self.directory.path().join("calls"))
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect()
        }

        /// Say `triggers` trigger `unit`.
        pub(crate) fn triggered(&self, unit: &str, triggers: &str) {
            std::fs::write(
                self.directory.path().join(format!("triggers-{unit}")),
                triggers,
            )
            .expect("its triggers");
        }

        /// Say `dependents` require `unit`, or are bound to it or part of it.
        pub(crate) fn required_by(&self, unit: &str, dependents: &str) {
            std::fs::write(
                self.directory.path().join(format!("dependents-{unit}")),
                dependents,
            )
            .expect("its dependents");
        }

        /// Say systemd keeps `unit` under the name `id`, or under none
        /// where `id` is empty.
        pub(crate) fn named(&self, unit: &str, id: &str) {
            std::fs::write(self.directory.path().join(format!("id-{unit}")), id).expect("its name");
        }

        /// Say `unit` is not active.
        pub(crate) fn inactive(&self, unit: &str) {
            std::fs::write(self.directory.path().join(format!("inactive-{unit}")), b"")
                .expect("marked");
        }

        /// The mark of `unit` stopped, there while it is.
        pub(crate) fn stopped(&self, unit: &str) -> std::path::PathBuf {
            self.directory.path().join(format!("stopped-{unit}"))
        }

        /// The runtime directory's drop-in over `unit`.
        pub(crate) fn drop_in(&self, unit: &str) -> std::path::PathBuf {
            Path::new(&self.runtime)
                .join(format!("{unit}.d"))
                .join(NAME)
        }
    }

    fn stopped(units: &[&str], stop: Stop) -> Stopped {
        Stopped {
            units: units.iter().map(|unit| (*unit).to_owned()).collect(),
            stop,
        }
    }

    /// The calls to the manager alone, without the journal's.
    fn of_the_manager(calls: &[String]) -> Vec<&str> {
        calls
            .iter()
            .map(String::as_str)
            .filter(|call| !call.starts_with("journalctl"))
            .collect()
    }

    #[test]
    fn units_are_held_by_a_drop_in_read_before_they_are_stopped_and_released_after() {
        let manager = StandIn::reading("");
        let swap = manager.drop_in("dev-zram0.swap");
        // A service behind its socket, which listens, and a timer, which
        // does not; and the swap, held too, said to trigger it.
        manager.triggered("a.service", "a.socket a.timer dev-zram0.swap a.socket");
        manager.inactive("a.timer");
        // A directory of drop-ins the image laid already is kept.
        std::fs::create_dir_all(swap.parent().expect("its directory")).expect("made");
        let held = held(
            &stopped(&["dev-zram0.swap", "a.service"], Stop::WithWhatRequiresThem),
            manager.units(),
        )
        .expect("held");
        // Each held by a copy of the image's drop-in.
        assert_eq!(
            std::fs::read_to_string(&swap).expect("laid"),
            super::tests::DROP_IN
        );
        assert!(manager.drop_in("a.service").is_file());
        assert_eq!(
            of_the_manager(&manager.calls()),
            [
                "show --property=Id --value -- dev-zram0.swap",
                "show --property=Id --value -- a.service",
                "daemon-reload",
                "show --property=DropInPaths --value -- dev-zram0.swap",
                "show --property=DropInPaths --value -- a.service",
                "show --property=TriggeredBy --value -- dev-zram0.swap",
                "show --property=TriggeredBy --value -- a.service",
                "is-active -- a.socket a.timer",
                "show --property=RequiredBy --property=RequisiteOf --property=BoundBy \
                 --property=ConsistsOf --value -- a.service",
                "show --property=RequiredBy --property=RequisiteOf --property=BoundBy \
                 --property=ConsistsOf --value -- dev-zram0.swap",
                "stop -- dev-zram0.swap a.service",
            ]
        );
        assert!(
            manager.stopped("dev-zram0.swap").exists() && manager.stopped("a.service").exists()
        );
        held.released(manager.units()).expect("released");
        assert!(
            !manager.stopped("dev-zram0.swap").exists() && !manager.stopped("a.service").exists()
        );
        // The drop-ins gone, the directory the daemon made with them, the
        // image's kept; the units started with the socket that listened,
        // which a start skipped while they were held may have failed, and
        // shown unheld.
        assert!(!swap.exists() && swap.parent().expect("its directory").is_dir());
        assert!(
            !manager
                .drop_in("a.service")
                .parent()
                .expect("its directory")
                .exists()
        );
        assert_eq!(
            of_the_manager(&manager.calls())[11..],
            [
                "daemon-reload",
                "start -- dev-zram0.swap a.service a.socket",
                "show --property=DropInPaths --value -- dev-zram0.swap",
                "show --property=DropInPaths --value -- a.service",
            ]
        );
    }

    /// Requirement: open-reds bc1cd99fdb -- what a breaker's stop took with
    /// its units, active before, is started again with them: the journal's
    /// flush, taken with the barrier before the pools, left journald off
    /// the pool for the rest of the round. Technique: partition -- a unit
    /// that requires the held one, one that requires that one, a trigger
    /// among them and one not active. Oracle: systemd.unit(5)'s stop
    /// propagation (`RequiredBy=`, `RequisiteOf=`, `BoundBy=`,
    /// `ConsistsOf=`).
    #[test]
    fn what_a_stop_takes_with_it_is_started_again_with_the_units() {
        let manager = StandIn::reading("");
        manager.triggered("pools.service", "pools.timer");
        manager.required_by("pools.service", "flush.service pools.timer idle.service");
        manager.required_by("flush.service", "endpoint.service pools.service");
        manager.inactive("idle.service");
        let held = held(
            &stopped(&["pools.service"], Stop::WithWhatRequiresThem),
            manager.units(),
        )
        .expect("held");
        let calls = manager.calls();
        let calls = of_the_manager(&calls);
        assert_eq!(
            calls[calls.len() - 2..],
            [
                "is-active -- flush.service idle.service endpoint.service",
                "stop -- pools.service",
            ]
        );
        held.released(manager.units()).expect("released");
        assert!(
            of_the_manager(&manager.calls())
                .contains(&"start -- pools.service pools.timer flush.service endpoint.service"),
            "{:?}",
            manager.calls()
        );
        // Stopped alone, nothing is taken with it, and nothing more started.
        let manager = StandIn::reading("");
        manager.required_by("pools.service", "flush.service");
        let alone =
            super::held(&stopped(&["pools.service"], Stop::Alone), manager.units()).expect("held");
        alone.released(manager.units()).expect("released");
        assert!(of_the_manager(&manager.calls()).contains(&"start -- pools.service"));
    }

    #[test]
    fn units_stopped_alone_leave_what_requires_them_running() {
        let manager = StandIn::reading("");
        let held = held(&stopped(&["agent.service"], Stop::Alone), manager.units()).expect("held");
        assert_eq!(
            of_the_manager(&manager.calls()).last(),
            Some(&"stop --job-mode=ignore-dependencies -- agent.service")
        );
        assert!(manager.stopped("agent.service").exists());
        held.released(manager.units()).expect("released");
    }

    #[test]
    fn units_the_module_s_script_stops_are_held_and_not_stopped_by_the_daemon() {
        let manager = StandIn::reading("");
        let held = held(
            &stopped(&["home.mount"], Stop::ByTheScript),
            manager.units(),
        )
        .expect("held");
        assert!(manager.drop_in("home.mount").is_file());
        assert_eq!(
            of_the_manager(&manager.calls()),
            [
                "show --property=Id --value -- home.mount",
                "daemon-reload",
                "show --property=DropInPaths --value -- home.mount",
                "show --property=TriggeredBy --value -- home.mount",
            ]
        );
        held.released(manager.units()).expect("released");
        assert!(of_the_manager(&manager.calls()).contains(&"start -- home.mount"));
    }

    #[test]
    fn a_drop_in_the_manager_did_not_read_holds_nothing_and_is_taken_away() {
        let manager = StandIn::showing(Unread);
        let why = held(
            &stopped(&["a.service"], Stop::WithWhatRequiresThem),
            manager.units(),
        )
        .expect_err("unheld");
        assert!(
            why.starts_with(&format!(
                "a.service is not held: systemd read no {} for it, only: ;",
                manager.drop_in("a.service").display()
            )),
            "{why}"
        );
        // Released all the same: nothing is left half held, the unit not
        // stopped, and started.
        assert!(
            why.ends_with("they are released and started again"),
            "{why}"
        );
        assert!(!manager.drop_in("a.service").exists());
        let calls = manager.calls();
        assert!(
            !of_the_manager(&calls)
                .iter()
                .any(|call| call.starts_with("stop"))
        );
        assert!(of_the_manager(&calls).contains(&"start -- a.service"));
    }

    #[test]
    fn a_unit_named_by_an_alias_is_held_under_the_name_systemd_keeps_it_by() {
        // Debian's `sshd.service` is `ssh.service`: the drop-in's `%n` is
        // `ssh.service`, so its copy is laid there, and the unit held,
        // stopped and started by that name -- once, named twice.
        let manager = StandIn::reading("");
        manager.named("sshd.service", "ssh.service");
        let held = held(
            &stopped(&["sshd.service", "ssh.service"], Stop::Alone),
            manager.units(),
        )
        .expect("held");
        assert!(manager.drop_in("ssh.service").is_file());
        assert!(!manager.drop_in("sshd.service").exists());
        assert_eq!(
            of_the_manager(&manager.calls()).last(),
            Some(&"stop --job-mode=ignore-dependencies -- ssh.service")
        );
        held.released(manager.units()).expect("released");
        assert!(of_the_manager(&manager.calls()).contains(&"start -- ssh.service"));
        // A name systemd says no unit for holds nothing.
        manager.named("gone.service", "");
        let why = held_none(&manager, "gone.service");
        assert!(
            why.starts_with("systemd names no unit gone.service; "),
            "{why}"
        );
    }

    /// Why `unit` could not be held by `manager`.
    fn held_none(manager: &StandIn, unit: &str) -> String {
        held(&stopped(&[unit], Stop::Alone), manager.units()).expect_err("unheld")
    }

    #[test]
    fn a_stop_a_start_replaced_is_asked_again_and_holds() {
        // The bus queued a start as the unit ended, which cancelled the
        // stop: asked again, the stop is not replaced, the start skipped.
        let manager = StandIn::reading("");
        let held = held(
            &stopped(&["canceled.service"], Stop::WithWhatRequiresThem),
            manager.units(),
        )
        .expect("held after the second stop");
        let calls = manager.calls();
        let stops: Vec<&str> = of_the_manager(&calls)
            .into_iter()
            .filter(|call| call.starts_with("stop"))
            .collect();
        assert_eq!(
            stops,
            ["stop -- canceled.service", "stop -- canceled.service"]
        );
        assert!(manager.stopped("canceled.service").exists());
        assert!(manager.drop_in("canceled.service").is_file());
        held.released(manager.units()).expect("released");
    }

    #[test]
    fn a_stop_that_fails_is_released_and_said() {
        let manager = StandIn::reading("");
        let why = held(
            &stopped(&["refused.service"], Stop::WithWhatRequiresThem),
            manager.units(),
        )
        .expect_err("failed");
        assert!(
            why.contains("stop -- refused.service failed: Failed to stop refused.service"),
            "{why}"
        );
        assert!(!manager.drop_in("refused.service").exists());
    }

    #[test]
    fn a_hold_that_cannot_be_laid_or_taken_away_says_where() {
        let manager = StandIn::reading("");
        // A unit whose directory of drop-ins is a file.
        std::fs::write(
            Path::new(&manager.units().runtime).join("file.service.d"),
            b"",
        )
        .expect("a file in its place");
        let why = held(
            &stopped(&["file.service"], Stop::WithWhatRequiresThem),
            manager.units(),
        )
        .expect_err("unlaid");
        assert!(why.contains("file.service.d: "), "{why}");
        // A drop-in that is not there to copy: the directory made for its
        // copy taken away again.
        let missing = Units {
            drop_in: "/nonexistent/held-stopped.conf",
            ..manager.units()
        };
        let copy = manager.drop_in("e.service");
        let why = held(&stopped(&["e.service"], Stop::Alone), missing).expect_err("uncopied");
        assert!(
            why.starts_with(&format!(
                "{}: No such file or directory (os error 2); and releasing them: ",
                copy.display()
            )),
            "{why}"
        );
        assert!(!copy.parent().expect("its directory").exists());
        // A unit whose drop-in's place is a directory.
        let place = manager.drop_in("dir.service");
        std::fs::create_dir_all(&place).expect("a directory in its place");
        let why = held(
            &stopped(&["dir.service"], Stop::WithWhatRequiresThem),
            manager.units(),
        )
        .expect_err("unwritten");
        assert!(why.starts_with(&format!("{}: ", place.display())), "{why}");
        // Held, then its drop-in taken away by someone else and another
        // laid beside it: the release says the one, keeps the directory
        // the daemon made with the other in it, and starts the unit all
        // the same.
        let held = held(
            &stopped(&["b.service"], Stop::WithWhatRequiresThem),
            manager.units(),
        )
        .expect("held");
        let laid = manager.drop_in("b.service");
        std::fs::remove_file(&laid).expect("taken away");
        std::fs::write(laid.with_file_name("other.conf"), b"").expect("another");
        let why = held.released(manager.units()).expect_err("not there");
        assert_eq!(
            why,
            format!("{}: No such file or directory (os error 2)", laid.display())
        );
        assert!(laid.with_file_name("other.conf").is_file());
        // Its directory replaced by a file: neither the drop-in nor the
        // directory can be taken away, and both are said.
        let held = super::held(
            &stopped(&["h.service"], Stop::WithWhatRequiresThem),
            manager.units(),
        )
        .expect("held");
        let laid = manager.drop_in("h.service");
        let directory = laid.parent().expect("its directory").to_owned();
        std::fs::remove_file(&laid).expect("taken away");
        std::fs::remove_dir(&directory).expect("and its directory");
        std::fs::write(&directory, b"").expect("a file in its place");
        let why = held.released(manager.units()).expect_err("not a directory");
        assert_eq!(
            why,
            format!(
                "{}: Not a directory (os error 20); {}: Not a directory (os error 20)",
                laid.display(),
                directory.display()
            )
        );
        assert!(
            of_the_manager(&manager.calls()).contains(&"start -- b.service"),
            "started"
        );
    }

    #[test]
    fn a_drop_in_still_read_after_its_release_is_said() {
        let manager = StandIn::showing(Kept);
        let held = held(
            &stopped(&["c.service"], Stop::WithWhatRequiresThem),
            manager.units(),
        )
        .expect("held");
        let why = held.released(manager.units()).expect_err("still held");
        assert_eq!(
            why,
            format!(
                "c.service is still held: {}",
                manager.drop_in("c.service").display()
            )
        );
    }

    #[test]
    fn a_manager_that_cannot_say_what_it_read_holds_nothing() {
        let manager = StandIn::showing(Failing);
        let why = held(
            &stopped(&["d.service"], Stop::WithWhatRequiresThem),
            manager.units(),
        )
        .expect_err("unshown");
        assert!(
            why.starts_with(&format!(
                "{} show --property=DropInPaths --value -- d.service failed: Failed to connect \
                 to bus; and releasing them: {0} show",
                manager.units().systemctl
            )),
            "{why}"
        );
        assert!(!manager.drop_in("d.service").exists());
    }

    #[test]
    fn what_the_manager_said_since_the_hold_names_the_units_and_what_started() {
        let journal = [
            // Another unit's line that is no start: not said.
            r#"{"UNIT":"other.service","MESSAGE":"Reloaded other.service.","__MONOTONIC_TIMESTAMP":"419050000"}"#,
            r#"{"UNIT":"dev-zram0.swap","MESSAGE":"Deactivated swap /dev/zram0.","__MONOTONIC_TIMESTAMP":"419060000"}"#,
            r#"{"UNIT":"NetworkManager-dispatcher.service","MESSAGE_ID":"7d4958e842da4a758f6c1cdc7b36dcc5","MESSAGE":"Starting NetworkManager-dispatcher.service...","__MONOTONIC_TIMESTAMP":"419100000"}"#,
            r#"{"UNIT":"dev-zram0.swap","MESSAGE":[100,101,118],"__MONOTONIC_TIMESTAMP":"419101000"}"#,
            // A line of no unit, and one that is no JSON: not said.
            r#"{"MESSAGE":"Reloading."}"#,
            "not json",
            r#"{"UNIT":"dev-zram0.swap","MESSAGE":"skipped"}"#,
            r#"{"UNIT":"dev-zram0.swap","__MONOTONIC_TIMESTAMP":"soon"}"#,
        ]
        .join("\n");
        let manager = StandIn::reading(&journal);
        let held = held(
            &stopped(&["dev-zram0.swap"], Stop::WithWhatRequiresThem),
            manager.units(),
        )
        .expect("held");
        assert_eq!(
            held.said(manager.units()),
            "since dev-zram0.swap was held, the manager said: \
             at 419.060 s, dev-zram0.swap: Deactivated swap /dev/zram0.; \
             at 419.100 s, NetworkManager-dispatcher.service: Starting \
             NetworkManager-dispatcher.service...; \
             at 419.101 s, dev-zram0.swap: dev; \
             at an unknown time, dev-zram0.swap: skipped; \
             at an unknown time, dev-zram0.swap: "
        );
        assert!(manager.calls().contains(
            &"journalctl --quiet --after-cursor=s=before --output=json _PID=1".to_owned()
        ));
        held.released(manager.units()).expect("released");
    }

    #[test]
    fn a_manager_silent_of_the_units_is_said_to_be_with_what_started_beside() {
        let manager = StandIn::reading(
            r#"{"UNIT":"x.service","MESSAGE_ID":"7d4958e842da4a758f6c1cdc7b36dcc5","MESSAGE":"Starting x.service...","__MONOTONIC_TIMESTAMP":"5000"}"#,
        );
        let held = held(
            &stopped(&["a.service"], Stop::WithWhatRequiresThem),
            manager.units(),
        )
        .expect("held");
        assert_eq!(
            held.said(manager.units()),
            "the manager said nothing of a.service since it was held, and started: at 0.005 s, \
             x.service: Starting x.service..."
        );
        let silent = StandIn::reading("");
        let quiet = Held {
            units: vec!["a.service".to_owned()],
            laid: Vec::new(),
            triggers: Vec::new(),
            dependents: Vec::new(),
            cursor: Ok("c".to_owned()),
        };
        assert_eq!(
            quiet.said(silent.units()),
            "the manager said nothing of a.service since it was held"
        );
        // Of two, as of two.
        let both = Held {
            units: vec!["a.service".to_owned(), "b.service".to_owned()],
            ..quiet
        };
        assert_eq!(
            both.said(silent.units()),
            "the manager said nothing of a.service b.service since they were held"
        );
        held.released(manager.units()).expect("released");
    }

    #[test]
    fn a_journal_that_cannot_be_read_is_said_so() {
        let manager = StandIn::reading("");
        let unread = Held {
            units: vec!["a.service".to_owned()],
            laid: Vec::new(),
            triggers: Vec::new(),
            dependents: Vec::new(),
            cursor: Err("no cursor".to_owned()),
        };
        assert_eq!(
            unread.said(manager.units()),
            "the journal could not be read: no cursor"
        );
        let units = Units {
            journalctl: "false",
            ..manager.units()
        };
        let failing = Held {
            cursor: Ok("c".to_owned()),
            ..unread
        };
        assert!(
            failing
                .said(units)
                .starts_with("the journal could not be read: "),
        );
        let missing = Units {
            journalctl: "/nonexistent/journalctl",
            ..manager.units()
        };
        assert!(
            failing
                .said(missing)
                .starts_with("the journal could not be read: "),
        );
    }

    #[test]
    fn a_manager_that_cannot_be_run_or_fails_each_step_of_the_release_is_said() {
        let manager = StandIn::reading("");
        let missing = Units {
            systemctl: "/nonexistent/systemctl",
            ..manager.units()
        };
        let why = held(&stopped(&["e.service"], Stop::Alone), missing).expect_err("unrun");
        assert!(
            why.starts_with(
                "/nonexistent/systemctl show --property=Id --value -- e.service could not be run: "
            ),
            "{why}"
        );
        assert!(!manager.drop_in("e.service").exists());
        // Held, then released by a manager that fails each step: each said,
        // and none skipped for the one before.
        let held = held(&stopped(&["f.service"], Stop::Alone), manager.units()).expect("held");
        let failing = Units {
            systemctl: "false",
            ..manager.units()
        };
        let why = held.released(failing).expect_err("failed");
        assert_eq!(
            why,
            "false daemon-reload failed: ; false start -- f.service failed: ; false show \
             --property=DropInPaths --value -- f.service failed: "
        );
        assert!(!manager.drop_in("f.service").exists());
    }

    #[test]
    fn a_unit_that_does_not_start_again_is_said() {
        let manager = StandIn::reading("");
        let held = held(
            &stopped(&["unstartable.service"], Stop::WithWhatRequiresThem),
            manager.units(),
        )
        .expect("held");
        assert!(
            held.released(manager.units())
                .expect_err("unstarted")
                .ends_with(
                    "start -- unstartable.service failed: Failed to start unstartable.service"
                ),
        );
    }

    #[test]
    fn triggers_whose_states_cannot_be_read_hold_nothing() {
        let manager = StandIn::reading("");
        manager.triggered("g.service", "g.socket");
        // A manager that reads the drop-in and says no state of the
        // socket that triggers the unit.
        let states = Path::new(&manager.units().runtime).with_file_name("states");
        atomos_testkit::executable::write(
            &states,
            format!(
                "#!/bin/sh\ncase \"$1 $2\" in\n\
                 'show --property=Id') echo g.service ;;\n\
                 'show --property=TriggeredBy') echo g.socket ;;\n\
                 show*) echo {} ;;\nesac\n",
                manager.drop_in("g.service").display()
            ),
            0o755,
        );
        let states = states.display().to_string();
        let mute = Units {
            systemctl: &states,
            ..manager.units()
        };
        let why = held(&stopped(&["g.service"], Stop::Alone), mute).expect_err("unread");
        assert!(
            why.starts_with(&format!(
                "{states} is-active -- g.socket said 0 states of 1 units: ;"
            )),
            "{why}"
        );
        assert!(!manager.drop_in("g.service").exists());
        let unrunnable = Units {
            systemctl: "/nonexistent/systemctl",
            ..manager.units()
        };
        assert!(
            super::active_triggers(&["g.service".to_owned()], unrunnable)
                .expect_err("unrun")
                .contains("could not be run")
        );
    }

    #[test]
    fn a_held_unit_s_lines_are_said_with_the_starts_just_before_each() {
        let line = |ours: bool, n: usize| (ours, format!("{n}"));
        let lines = (0..10)
            .map(|n| line(false, n))
            .chain([line(true, 10)])
            .chain((11..13).map(|n| line(false, n)))
            .chain([line(true, 13)])
            .chain((14..20).map(|n| line(false, n)));
        let (ours, first) = super::excerpt(lines);
        assert_eq!(ours, ["7", "8", "9", "10", "11", "12", "13"]);
        // Where none is the unit's, the first starts, as many as are said.
        assert_eq!(first.len(), super::SAID_AT_MOST);
        assert_eq!(first.last().map(String::as_str), Some("17"));
        // As many as are said at most, however often the unit was skipped.
        let (ours, first) = super::excerpt((0..40).map(|n| line(n % 2 == 0, n)));
        assert_eq!(ours.len(), super::SAID_AT_MOST);
        assert_eq!(first.len(), super::SAID_AT_MOST);
    }

    #[test]
    fn the_image_s_drop_in_holds_by_the_path_of_its_copy() {
        // The build's drop-in, where the build places it, whose condition
        // names the copy the daemon lays: under the runtime directory, in
        // the unit's directory of drop-ins, by the daemon's name.
        assert_eq!(
            super::MACHINE.drop_in,
            atomos_test_image::layer::HELD_STOPPED
        );
        assert!(
            atomos_test_image::layer::held_stopped_drop_in()
                .expect("the held drop-in")
                .ends_with(&format!(
                    "\n[Unit]\nConditionPathExists=!{}/%n.d/{NAME}\n",
                    super::MACHINE.runtime
                )),
        );
        assert_eq!(NAME, atomos_test_image::layer::HELD);
        assert_eq!(super::MACHINE.runtime, "/run/systemd/system");
        assert_eq!(super::MACHINE.systemctl, "systemctl");
        assert_eq!(super::MACHINE.journalctl, "journalctl");
    }
}
