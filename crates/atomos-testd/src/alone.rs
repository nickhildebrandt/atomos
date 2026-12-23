// SPDX-License-Identifier: Apache-2.0

//! A start whose cluster's other members are all gone (decision 0148,
//! amended 2026-12-27; the review of block k3sordered, finding 3): told on
//! the daemon's line, `alone`, the daemon marks the next start so and
//! starts the machine again. The mark is a property of the dataset k3s
//! keeps the cluster's data on ([`DATA`]), the one place of a member that
//! outlives a start -- the root's writable layer is memory -- named as
//! atomos's own properties are ([`MARK`]). The start reads it and takes it
//! away before it asks anything, and answers every claim of its cluster's
//! -- k3s's own, and each attack that takes this server's voter -- as
//! asked elsewhere, saying why ([`THE_CLUSTER_AWAY`]): asked against no
//! quorum, each would wait out its own patience, minutes each, for what
//! the machine cannot have until a member is back. The harness asks them
//! on the line once one is.

use std::path::Path;
use std::time::Duration;

use atomos_test_answer::{ALONE_STATES, THE_CLUSTER_AWAY, Takes, VOTER_WAITED};
use atomos_test_world::claim::{Check, Claim};

use crate::answer::{self, Answer, Asking};
use crate::journal::{self, JOURNALCTL, Line};

/// Where k3s keeps the cluster's data on a member, on a dataset of its
/// pool: `atomos_config::project::CLUSTER_DATA`, held equal by this
/// module's tests.
pub(crate) const DATA: &str = "/var/lib/rancher/k3s";

/// The property of [`DATA`]'s dataset that marks the next start as alone:
/// a user property (zfsprops(7), a name with a colon), in atomos's own
/// namespace, as `atomos:early-key` is.
pub(crate) const MARK: &str = "atomos:alone";

/// What the mark says where it is set.
const MARKED: &str = "marked";

/// What a start alone is read and marked by: where the machine keeps its
/// cluster's data, and the programs that read and mark it -- the machine's
/// own ([`MACHINE`]), stand-ins in tests.
pub(crate) struct Machine<'a> {
    /// Where k3s keeps the cluster's data: [`DATA`] on the machine.
    pub(crate) data: &'a str,
    /// OpenZFS's `zfs`, that reads, sets and takes away the mark.
    pub(crate) zfs: &'a str,
    /// systemd's `systemctl`, that says a unit's state.
    pub(crate) systemctl: &'a str,
    /// journald's `journalctl`, that says a unit started.
    pub(crate) journalctl: &'a str,
}

/// The machine's own place and programs.
pub(crate) const MACHINE: Machine<'static> = Machine {
    data: DATA,
    zfs: "zfs",
    systemctl: "systemctl",
    journalctl: JOURNALCTL,
};

/// How long each of `zfs`'s commands is given: one property of one
/// dataset, read or written at once.
const PATIENCE: Duration = Duration::from_secs(30);

/// The unit that gives the cluster's turn back at every start of a server
/// that takes pushed versions, once its member is back and the quorum
/// whole -- waiting for that four minutes at most, and then ending short,
/// said (roadmap M5.244): `atomos_config::schema::update::REJOIN`, held
/// equal by this module's tests. Each writer of a pushed version is
/// ordered after it, so that no version is written while the cluster's
/// turn may still be held.
pub(crate) const REJOIN: &str = "atomos-update-rejoin.service";

/// Whether `claim` is its cluster's: one of k3s's, or an attack that takes
/// this server's voter -- what a start with no other member cannot ask.
pub(crate) fn the_clusters(claim: &Claim) -> bool {
    claim.id.starts_with("k3s:")
        || matches!(
            claim.check,
            Check::Attack {
                takes: Takes::Voter,
                ..
            }
        )
}

/// Whether `claim` waits for the turn's rejoin: a unit its command starts
/// ([`started_by`]) is ordered after [`REJOIN`], as `after` reads the
/// unit's order from systemd -- an update's writer on a server of a site's
/// cluster. At a start alone the rejoin waits for a quorum the machine
/// cannot have until every member is back, and the writer, after it,
/// waits as long and writes nothing (the cluster's QEMU run of
/// 2026-12-29: `updates:writer_unreached` waited out its 240 s); what such
/// a claim asks is answered once a member is back. A unit whose order
/// cannot be read is taken as ordered after nothing, and the claim asked.
pub(crate) fn waits_for_the_rejoin(claim: &Claim, after: &dyn Fn(&str) -> Vec<String>) -> bool {
    started_by(claim)
        .iter()
        .any(|unit| after(unit).iter().any(|ordered| ordered == REJOIN))
}

/// The services `claim`'s command starts: each word naming a service that
/// follows `systemctl start` in its argument vector, read as one command
/// line, its options passed by -- as a claim's script starts the unit it
/// asks of, a writer's instance among them. A claim that runs no command
/// starts none.
fn started_by(claim: &Claim) -> Vec<String> {
    let Some(argv) = command_of(&claim.check) else {
        return Vec::new();
    };
    // A command's end -- `;`, `&`, `|`, a brace or a parenthesis -- a word
    // of its own, so that no word after it reads as started; a quote none.
    let line: String = argv
        .join(" ")
        .chars()
        .map(|at| match at {
            ';' | '&' | '|' | '(' | ')' | '{' | '}' => " ; ".to_owned(),
            '\'' | '"' => " ".to_owned(),
            other => other.to_string(),
        })
        .collect();
    let words: Vec<&str> = line.split_whitespace().collect();
    let mut started = Vec::new();
    for (at, pair) in words.windows(2).enumerate() {
        if pair == ["systemctl", "start"] {
            started.extend(
                words
                    .iter()
                    .skip(at + 2)
                    .skip_while(|word| word.starts_with('-'))
                    .take_while(|word| word.ends_with(".service"))
                    .map(|word| (*word).to_owned()),
            );
        }
    }
    started
}

/// The argument vector `check` runs, where it runs one: a command's, an
/// attack's -- inside a claim not built as well.
fn command_of(check: &Check) -> Option<&[String]> {
    match check {
        Check::CommandSucceeds { argv }
        | Check::CommandOutputContains { argv, .. }
        | Check::CommandOutputExcludes { argv, .. }
        | Check::CommandRefused { argv, .. }
        | Check::Attack { argv, .. } => Some(argv),
        Check::Unbuilt { claim, .. } => command_of(claim),
        _ => None,
    }
}

/// What `unit` is ordered after, as systemd says it (`After`), within
/// [`PATIENCE`] -- an instance read from its template where it is not
/// loaded -- or nothing, where systemd could not be asked.
pub(crate) fn ordered_after(machine: &Machine<'_>, unit: &str) -> Vec<String> {
    answer::output_within(
        &[
            machine.systemctl,
            "show",
            "--property=After",
            "--value",
            unit,
        ],
        PATIENCE,
    )
    .ok()
    .filter(|ran| ran.worked)
    .map_or_else(Vec::new, |ran| {
        ran.printed.split_whitespace().map(str::to_owned).collect()
    })
}

/// `ask`, where the start is not `alone`; where it is, each claim of its
/// cluster's ([`the_clusters`]) and each that waits for the turn's rejoin
/// ([`waits_for_the_rejoin`], each unit's order read by `after`) said to
/// be asked elsewhere ([`THE_CLUSTER_AWAY`]) and not asked.
pub(crate) fn asking(
    alone: bool,
    after: impl Fn(&str) -> Vec<String>,
    ask: impl Fn(&Claim, &Asking) -> Answer,
) -> impl Fn(&Claim, &Asking) -> Answer {
    move |claim, asking| {
        if alone && (the_clusters(claim) || waits_for_the_rejoin(claim, &after)) {
            Answer::Elsewhere(THE_CLUSTER_AWAY)
        } else {
            ask(claim, asking)
        }
    }
}

/// The next start marked as alone, on the dataset of `machine`'s cluster's
/// data ([`DATA`]).
///
/// # Errors
///
/// Where the machine keeps no cluster's data on a dataset, or `zfs` did not
/// set the property: said, and nothing started again.
pub(crate) fn marked(machine: &Machine<'_>) -> Result<(), String> {
    let dataset = dataset_of(machine, machine.data)?;
    zfs(machine, &["set", &format!("{MARK}={MARKED}"), &dataset]).map(drop)
}

/// Whether this start was marked as alone -- the mark taken away at once,
/// so that the start after asks everything again. A machine with no
/// cluster's data is never alone; a mark that cannot be read or taken away
/// is said, and the start is not taken as alone.
pub(crate) fn taken(machine: &Machine<'_>) -> Result<bool, String> {
    if !Path::new(machine.data).exists() {
        return Ok(false);
    }
    let dataset = dataset_of(machine, machine.data)?;
    let value = zfs(machine, &["get", "-H", "-o", "value", MARK, &dataset])?;
    if value.trim() != MARKED {
        return Ok(false);
    }
    zfs(machine, &["inherit", MARK, &dataset])?;
    Ok(true)
}

/// Whether this start is alone, as [`taken`] reads it -- where it is, said
/// first, with what it reached alone ([`at_the_start`]); where the mark
/// cannot be read, said, and the start not taken as alone -- each line
/// said by `say`.
pub(crate) fn this_start(machine: &Machine<'_>, say: &dyn Fn(&str)) -> bool {
    let alone = match taken(machine) {
        Ok(alone) => alone,
        Err(why) => {
            say(&format!("TESTD alone unread\t{why}"));
            false
        }
    };
    if alone {
        say(&format!("TESTD alone\t{THE_CLUSTER_AWAY}"));
        for line in at_the_start(machine) {
            say(&line);
        }
    }
    alone
}

/// The dataset `path` is on, as `zfs list` names it for a path.
fn dataset_of(machine: &Machine<'_>, path: &str) -> Result<String, String> {
    let name = zfs(machine, &["list", "-H", "-o", "name", path])?;
    let name = name.trim();
    if name.is_empty() || name.contains(char::is_whitespace) {
        return Err(format!("{path} is on no one dataset: {name:?}"));
    }
    Ok(name.to_owned())
}

/// `zfs` with `arguments`, within [`PATIENCE`]: what it printed.
fn zfs(machine: &Machine<'_>, arguments: &[&str]) -> Result<String, String> {
    let argv: Vec<&str> = std::iter::once(machine.zfs)
        .chain(arguments.iter().copied())
        .collect();
    let ran = answer::output_within(&argv, PATIENCE)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!("{}: {}", argv.join(" "), ran.said.trim()))
    }
}

/// What `unit`'s state is, as systemd says it (`ActiveState`): the line's
/// `state <unit>`, answered as [`stated`] says it.
pub(crate) fn state(machine: &Machine<'_>, unit: &str) -> String {
    let read = answer::output_within(
        &[
            machine.systemctl,
            "show",
            "--property=ActiveState",
            "--value",
            unit,
        ],
        PATIENCE,
    )
    .map_err(String::from)
    .and_then(|ran| {
        if ran.worked {
            Ok(ran.printed)
        } else {
            Err(ran.said.trim().to_owned())
        }
    });
    stated(unit, read.as_deref().map_err(String::as_str))
}

/// `unit`'s state as `systemctl show` printed it, `read`, as the line says
/// it: `TESTD state <unit>\t<state>` -- or, after the tab, `unread:` and
/// why, where systemd said nothing or could not be asked.
fn stated(unit: &str, read: Result<&str, &str>) -> String {
    match read.map(str::trim) {
        Ok("") => format!("TESTD state {unit}\tunread: systemd said nothing"),
        Ok(state) => format!("TESTD state {unit}\t{state}"),
        Err(why) => format!("TESTD state {unit}\tunread: {why}"),
    }
}

/// How long a start alone waits for each unit that has to be active to
/// have started before it says the states ([`at_the_start`]): the boot's
/// own transaction, which reached both targets 6.6 s into the start in the
/// cluster's QEMU run of 2026-12-27 -- a minute.
const REACHED_WITHIN: Duration = Duration::from_mins(1);

/// What a start alone says before it asks any claim: each unit of
/// [`ALONE_STATES`] by its state, as `state` says it -- each that has to be
/// `active` once systemd said it started ([`STARTED`]), within
/// [`REACHED_WITHIN`], or why not; k3s after its authorities, so that its
/// own start is the one that waits. Said at once, before the round: the
/// line is served only after it, and its claims may wait for the cluster
/// (an update's writer waits for the turn's rejoin, which waits for k3s).
pub(crate) fn at_the_start(machine: &Machine<'_>) -> Vec<String> {
    said_at_the_start(machine.journalctl, REACHED_WITHIN, |unit| {
        state(machine, unit)
    })
}

/// [`at_the_start`], the journal read by `journalctl` -- a stand-in in
/// tests -- within `within`, each state read by `read`.
fn said_at_the_start(
    journalctl: &str,
    within: Duration,
    read: impl Fn(&str) -> String,
) -> Vec<String> {
    ALONE_STATES
        .iter()
        .map(|(unit, state)| {
            if *state == "active"
                && let Err(why) = started(journalctl, unit, within)
            {
                return format!(
                    "TESTD state {unit}\tunread: not started within {} s: {why}",
                    within.as_secs()
                );
            }
            read(unit)
        })
        .collect()
}

/// The identifier of systemd's journal entry that a unit started
/// (`SD_MESSAGE_UNIT_STARTED`, sd-messages.h): written once its start job
/// is done -- of k3s, once it said it is ready.
const STARTED: &str = "39f53479d3a045ac8e11786248231fbf";

/// `unit` started in this boot, waited for as long as a claim that takes
/// the voter waits for the quorum ([`VOTER_WAITED`]): the line's `ready
/// <unit>`.
///
/// # Errors
///
/// Where systemd did not say so within the wait: what the journal was
/// asked, and what it said.
pub(crate) fn ready(machine: &Machine<'_>, unit: &str) -> Result<(), String> {
    started(machine.journalctl, unit, VOTER_WAITED)
}

/// `unit` started in this boot, as `journalctl` -- a stand-in in tests --
/// says it, `within` at most: any entry of systemd's own of the unit's
/// start ([`STARTED`]).
fn started(journalctl: &str, unit: &str, within: Duration) -> Result<(), String> {
    journal::says(
        journalctl,
        &[
            "--boot=0",
            "--quiet",
            "--output=cat",
            &format!("MESSAGE_ID={STARTED}"),
            "_PID=1",
            &format!("UNIT={unit}"),
        ],
        &Line::Holding(Vec::new()),
        within,
        PATIENCE,
    )
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::Path;
    use std::time::Duration;

    use super::{
        ALONE_STATES, Answer, Asking, Claim, DATA, MARK, Machine, REJOIN, THE_CLUSTER_AWAY, asking,
        marked, ordered_after, ready, started, started_by, state, stated, taken, the_clusters,
        this_start, waits_for_the_rejoin,
    };

    /// A stand-in program `name` in `directory`, a shell script of `body`:
    /// its path.
    fn stand_in(directory: &Path, name: &str, body: &str) -> String {
        let path = directory.join(name);
        atomos_testkit::executable::write(&path, format!("#!/bin/sh\n{body}"), 0o755);
        path.to_str().expect("a path in UTF-8").to_owned()
    }

    /// A stand-in `zfs` in `directory` that keeps the mark of one dataset,
    /// `tank/k3s`, as OpenZFS keeps a user property -- set, read (`-` where
    /// it is not set) and taken away -- each command it was given a line of
    /// `log`.
    fn pool(directory: &Path, log: &Path) -> String {
        let value = directory.join("value");
        stand_in(
            directory,
            "zfs",
            &format!(
                "echo \"$*\" >> {log}\ncase \"$1\" in\nlist) echo tank/k3s ;;\n\
                 set) echo \"${{2#*=}}\" > {value} ;;\nget) cat {value} 2>/dev/null || echo - ;;\n\
                 inherit) rm -f {value} ;;\nesac\n",
                log = log.display(),
                value = value.display()
            ),
        )
    }

    fn claim(id: &str, kind: &str, fields: &[&str]) -> Claim {
        crate::program::tests::claimed(id, kind, fields)
    }

    /// Requirement: decision 0148, amended 2026-12-27 (the review of block
    /// k3sordered, finding 3) -- a start whose cluster's other members are
    /// gone asks none of its cluster's claims and says each so, and asks
    /// every other claim as any start does. Technique: equivalence
    /// partitioning over the claims -- k3s's, an attack that takes the
    /// voter, an attack that takes the workload alone, the base's of the
    /// same origin -- and over the start, alone or not. Oracle: the
    /// decision.
    #[test]
    fn a_start_alone_asks_none_of_its_cluster_s_claims_and_says_so() {
        let claims = [
            (claim("k3s:ready", "command-succeeds", &["true"]), true),
            (
                claim("layers:lower_layers_serve", "attack", &["voter", "true"]),
                true,
            ),
            (
                claim("layers:lower_layers_serve", "attack", &["workload", "true"]),
                false,
            ),
            (
                claim("vault:holds/k3s_lab", "command-succeeds", &["true"]),
                false,
            ),
            (
                claim(
                    "storage:owned/var/lib/rancher/k3s",
                    "command-succeeds",
                    &["true"],
                ),
                false,
            ),
        ];
        for (claim, clusters) in &claims {
            assert_eq!(the_clusters(claim), *clusters, "{}", claim.id);
        }
        let held = || Answer::Ok(crate::answer::value("held"));
        let asked = |_: &Claim, _: &Asking| held();
        let alone = asking(true, |_: &str| Vec::new(), asked);
        let started = asking(false, |_: &str| Vec::new(), asked);
        let fresh = Asking::default();
        for (claim, clusters) in &claims {
            let expected = if *clusters {
                Answer::Elsewhere(THE_CLUSTER_AWAY)
            } else {
                held()
            };
            assert_eq!(alone(claim, &fresh), expected, "{}", claim.id);
            assert_eq!(started(claim, &fresh), held(), "{}", claim.id);
        }
    }

    /// The writer's instance a claim starts, as `updates:writer_unreached`
    /// starts it: a drop-in laid, the manager reloaded, the start bounded.
    const WRITER: &str = "atomos-update-push-a@claim.service";

    /// What a stand-in manager says `unit` is ordered after: the writer's
    /// instance after the rejoin, every other unit after `basic.target`
    /// alone.
    fn order(unit: &str) -> Vec<String> {
        let after: &[&str] = if unit == WRITER {
            &["basic.target", REJOIN, "atomos-update-brake-clock.service"]
        } else {
            &["basic.target"]
        };
        after.iter().map(|unit| (*unit).to_owned()).collect()
    }

    /// Requirement: decision 0148, amended 2026-12-27, and roadmap M5.244
    /// -- at a start alone, a claim that starts a unit ordered after the
    /// turn's rejoin, an update's writer, is its cluster's and said asked
    /// elsewhere, as the unit's own order says it; a claim that starts a
    /// unit after nothing of the turn's, or only reads the writer, is
    /// asked; and any start not alone asks each. Technique: equivalence
    /// partitioning over what a claim's command starts -- the writer's
    /// instance, another unit, none -- with a stand-in manager's order.
    /// Oracle: the units' order, and the decision.
    #[test]
    fn a_start_alone_leaves_a_claim_whose_writer_waits_for_the_rejoin() {
        let script = format!(
            "mkdir -p /run/systemd/system/{WRITER}.d && systemctl daemon-reload && \
             timeout 240 systemctl start {WRITER}; reached=$?; exit $reached"
        );
        let claims = [
            (
                claim(
                    "updates:writer_unreached",
                    "command-succeeds",
                    &["timeout", "270", "bash", "-c", &script],
                ),
                true,
            ),
            (
                claim(
                    "updates:clock_wait_unprivileged",
                    "command-succeeds",
                    &["sh", "-c", "systemctl start atomos-update-raise.service"],
                ),
                false,
            ),
            (
                claim(
                    "updates:writer",
                    "command-succeeds",
                    &["systemctl", "show", "--property=User", WRITER],
                ),
                false,
            ),
        ];
        for (claim, waits) in &claims {
            assert_eq!(waits_for_the_rejoin(claim, &order), *waits, "{}", claim.id);
            assert!(!the_clusters(claim), "{}", claim.id);
        }
        let held = || Answer::Ok(crate::answer::value("held"));
        let asked = |_: &Claim, _: &Asking| held();
        let alone = asking(true, order, asked);
        let started = asking(false, order, asked);
        let fresh = Asking::default();
        for (claim, waits) in &claims {
            let expected = if *waits {
                Answer::Elsewhere(THE_CLUSTER_AWAY)
            } else {
                held()
            };
            assert_eq!(alone(claim, &fresh), expected, "{}", claim.id);
            assert_eq!(started(claim, &fresh), held(), "{}", claim.id);
        }
    }

    /// Requirement: a claim's started units are the services named after
    /// `systemctl start` in its fields, as a script writes them. Technique:
    /// equivalence partitioning of how a start is written -- with options,
    /// several units, quoted, after a separator, a stop, a socket, none.
    /// Oracle: the shell's own reading of the words.
    #[test]
    fn the_units_a_claim_starts_are_the_services_after_its_systemctl_start() {
        let started = |fields: &[&str]| started_by(&claim("a:b", "command-succeeds", fields));
        assert_eq!(
            started(&["systemctl", "start", "--no-block", "a.service", "b.service"]),
            ["a.service", "b.service"]
        );
        assert_eq!(
            started(&[
                "sh",
                "-c",
                "x && { systemctl start 'c@d.service'; }; e.service"
            ]),
            ["c@d.service"]
        );
        assert_eq!(
            started(&[
                "sh",
                "-c",
                "systemctl stop a.service; systemctl start a.socket"
            ]),
            Vec::<String>::new()
        );
        assert_eq!(started(&["true"]), Vec::<String>::new());
    }

    /// Requirement: a unit's order is read from systemd's manager, and
    /// nothing where it cannot be asked, so that the claim is asked.
    /// Technique: a stand-in `systemctl` that knows one unit and refuses
    /// every other. Oracle: the stand-in's answer and its record of what
    /// it was asked.
    #[test]
    fn a_unit_s_order_is_read_from_systemd_s_manager_or_is_none() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = directory.path().join("log");
        let systemctl = stand_in(
            directory.path(),
            "systemctl",
            &format!(
                "echo \"$*\" >> {log}\n[ \"$4\" = {WRITER} ] && echo 'basic.target {REJOIN}' \
                 && exit 0\necho 'Failed to connect to bus' >&2\nexit 1\n",
                log = log.display()
            ),
        );
        let machine = Machine {
            data: "/nonexistent/k3s",
            zfs: "/nonexistent/zfs",
            systemctl: &systemctl,
            journalctl: "/nonexistent/journalctl",
        };
        assert_eq!(ordered_after(&machine, WRITER), ["basic.target", REJOIN]);
        assert_eq!(
            ordered_after(&machine, "none.service"),
            Vec::<String>::new()
        );
        assert_eq!(
            std::fs::read_to_string(&log).expect("the stand-in ran"),
            format!(
                "show --property=After --value {WRITER}\n\
                 show --property=After --value none.service\n"
            )
        );
    }

    /// Requirement: the rejoin is the unit the configuration names.
    /// Technique: the one name. Oracle:
    /// `atomos_config::schema::update::REJOIN`.
    #[test]
    fn the_rejoin_is_the_unit_the_configuration_names() {
        assert_eq!(REJOIN, atomos_config::schema::update::REJOIN);
    }

    /// Requirement: the mark is read where k3s keeps the cluster's data.
    /// Technique: the one path, as the configuration says it. Oracle:
    /// `atomos_config::project::CLUSTER_DATA`.
    #[test]
    fn the_mark_is_read_where_k3s_keeps_the_cluster_s_data() {
        assert_eq!(DATA, atomos_config::project::CLUSTER_DATA);
    }

    /// Requirement: `state <unit>` says the unit's state as systemd has it,
    /// and why where it has none to say (docs/boot/testd.md). Technique:
    /// equivalence partitioning of what `systemctl show` came to -- a
    /// state, nothing, a failure. Oracle: the specification's line.
    #[test]
    fn a_unit_s_state_is_said_as_systemd_says_it_or_why_not() {
        assert_eq!(
            stated("k3s.service", Ok("activating\n")),
            "TESTD state k3s.service\tactivating"
        );
        assert_eq!(
            stated("k3s.service", Ok("\n")),
            "TESTD state k3s.service\tunread: systemd said nothing"
        );
        assert_eq!(
            stated("k3s.service", Err("Failed to connect to bus")),
            "TESTD state k3s.service\tunread: Failed to connect to bus"
        );
    }

    /// Requirement: decision 0148, amended 2026-12-27 -- a start alone says
    /// before any claim each unit's state, each that has to be active once
    /// systemd said it started, and why not where it never did
    /// (docs/boot/testd.md). Technique: a stand-in journal that has the
    /// entries -- `echo` -- and one that has none, `true`, waited for no
    /// time; the states read by a stand-in. Oracle: the specification's
    /// line and the configuration's names of k3s's units; the red case
    /// names each unit not started, and k3s is read all the same.
    #[test]
    fn a_start_alone_says_its_targets_reached_and_k3s_s_state_first() {
        let units = super::ALONE_STATES.map(|(unit, _)| unit);
        assert_eq!(
            units[2..],
            [
                atomos_config::project::AUTHORITIES_UNIT,
                atomos_config::project::K3S_UNIT
            ]
        );
        let read = |unit: &str| format!("TESTD state {unit}\tread");
        assert_eq!(
            super::said_at_the_start("echo", Duration::ZERO, read),
            units.map(|unit| format!("TESTD state {unit}\tread"))
        );
        let unstarted = super::said_at_the_start("true", Duration::ZERO, read);
        for (said, unit) in unstarted.iter().zip(&units[..3]) {
            assert!(
                said.starts_with(&format!(
                    "TESTD state {unit}\tunread: not started within 0 s: "
                )) && said.contains(&format!("UNIT={unit}")),
                "{said}"
            );
        }
        assert_eq!(unstarted[3], "TESTD state k3s.service\tread");
    }

    /// Requirement: `ready <unit>` holds once systemd's journal has the
    /// unit's start, and says why not where it never does within its wait
    /// (docs/boot/testd.md). Technique: a stand-in journal that has an
    /// entry -- `echo`, printing what it was asked -- and one that has
    /// none, `true`, waited for no time. Oracle: the specification; the
    /// red case names what was asked.
    #[test]
    fn a_unit_s_start_is_the_journal_s_entry_of_it() {
        started("echo", "k3s.service", Duration::ZERO).expect("an entry");
        let journal = Machine {
            data: "/nonexistent/k3s",
            zfs: "/nonexistent/zfs",
            systemctl: "/nonexistent/systemctl",
            journalctl: "echo",
        };
        ready(&journal, "k3s.service").expect("an entry, read from the machine's journal");
        let why = started("true", "k3s.service", Duration::ZERO).expect_err("no entry");
        assert!(
            why.contains("MESSAGE_ID=39f53479d3a045ac8e11786248231fbf")
                && why.contains("UNIT=k3s.service"),
            "{why}"
        );
    }

    /// Requirement: decision 0148, amended 2026-12-27 -- `alone` marks the
    /// next start on the dataset k3s keeps the cluster's data on, and that
    /// start reads the mark and takes it away, so that the start after asks
    /// everything again; a machine with no cluster's data is never alone
    /// (docs/boot/testd.md). Technique: a stand-in `zfs` that keeps the
    /// property as OpenZFS does; a state-based sequence -- marked, taken,
    /// taken again -- and a machine with no such place. Oracle: the
    /// specification, and the stand-in's record of each command.
    #[test]
    fn the_mark_is_set_on_the_cluster_s_dataset_and_taken_away_by_the_start_it_marks() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (data, log) = (directory.path().join("k3s"), directory.path().join("log"));
        std::fs::create_dir(&data).expect("the cluster's data");
        let data = data.to_str().expect("a path in UTF-8");
        let zfs = pool(directory.path(), &log);
        let machine = Machine {
            data,
            zfs: &zfs,
            systemctl: "/nonexistent/systemctl",
            journalctl: "/nonexistent/journalctl",
        };
        assert_eq!(taken(&machine), Ok(false), "no mark set");
        assert_eq!(marked(&machine), Ok(()));
        assert_eq!(taken(&machine), Ok(true), "the mark set");
        assert_eq!(taken(&machine), Ok(false), "the mark taken away");
        assert_eq!(
            std::fs::read_to_string(&log).expect("the stand-in ran"),
            [
                format!("list -H -o name {data}"),
                format!("get -H -o value {MARK} tank/k3s"),
                format!("list -H -o name {data}"),
                format!("set {MARK}=marked tank/k3s"),
                format!("list -H -o name {data}"),
                format!("get -H -o value {MARK} tank/k3s"),
                format!("inherit {MARK} tank/k3s"),
                format!("list -H -o name {data}"),
                format!("get -H -o value {MARK} tank/k3s"),
                String::new(),
            ]
            .join("\n")
        );
        let nowhere = Machine {
            data: "/nonexistent/k3s",
            ..machine
        };
        std::fs::remove_file(&log).expect("the record of the start before");
        assert_eq!(taken(&nowhere), Ok(false));
        assert!(!log.exists(), "zfs is not asked where there is no cluster");
    }

    /// Requirement: a mark that cannot be set says why and starts nothing
    /// again; one that cannot be read says why, and the start is not taken
    /// as alone (docs/boot/testd.md). Technique: partition of what `zfs`
    /// comes to -- a refusal, no one dataset named (none, two), no program
    /// there. Oracle: the specification; each refusal names the command
    /// and what it said, or the path and what was named.
    #[test]
    fn a_mark_zfs_cannot_set_or_read_is_refused_and_says_why() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let data = directory.path().to_str().expect("a path in UTF-8");
        let refusing = stand_in(
            directory.path(),
            "refusing",
            "echo \"cannot open 'tank/k3s': dataset does not exist\" >&2\nexit 1\n",
        );
        let machine = Machine {
            data,
            zfs: &refusing,
            systemctl: "/nonexistent/systemctl",
            journalctl: "/nonexistent/journalctl",
        };
        let refused = format!(
            "{refusing} list -H -o name {data}: cannot open 'tank/k3s': dataset does not exist"
        );
        assert_eq!(marked(&machine), Err(refused.clone()));
        assert_eq!(taken(&machine), Err(refused));
        let none = stand_in(directory.path(), "none", "exit 0\n");
        let two = stand_in(directory.path(), "two", "echo 'tank/a tank/b'\n");
        for (zfs, named) in [(&none, ""), (&two, "tank/a tank/b")] {
            let machine = Machine { zfs, ..machine };
            let said = format!("{data} is on no one dataset: {named:?}");
            assert_eq!(marked(&machine), Err(said.clone()));
            assert_eq!(taken(&machine), Err(said));
        }
        let missing = Machine {
            zfs: "/nonexistent/zfs",
            ..machine
        };
        let why = marked(&missing).expect_err("no zfs to set the mark");
        assert!(why.contains("/nonexistent/zfs could not be run"), "{why}");
    }

    /// Requirement: `state <unit>` reads the unit's `ActiveState` from
    /// systemd, and says why where systemd cannot be asked
    /// (docs/boot/testd.md). Technique: a stand-in `systemctl` that knows
    /// one unit and refuses every other. Oracle: the specification's line,
    /// and the stand-in's record of what it was asked.
    #[test]
    fn a_unit_s_state_is_read_from_systemd_s_manager_or_says_why_not() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = directory.path().join("log");
        let systemctl = stand_in(
            directory.path(),
            "systemctl",
            &format!(
                "echo \"$*\" >> {log}\n[ \"$4\" = k3s.service ] && echo activating && exit 0\n\
                 echo 'Failed to connect to bus' >&2\nexit 1\n",
                log = log.display()
            ),
        );
        let machine = Machine {
            data: "/nonexistent/k3s",
            zfs: "/nonexistent/zfs",
            systemctl: &systemctl,
            journalctl: "/nonexistent/journalctl",
        };
        assert_eq!(
            state(&machine, "k3s.service"),
            "TESTD state k3s.service\tactivating"
        );
        assert_eq!(
            state(&machine, "none.service"),
            "TESTD state none.service\tunread: Failed to connect to bus"
        );
        assert_eq!(
            std::fs::read_to_string(&log).expect("the stand-in ran"),
            "show --property=ActiveState --value k3s.service\n\
             show --property=ActiveState --value none.service\n"
        );
    }

    /// Requirement: decision 0148, amended 2026-12-27 -- a start marked
    /// alone says so first, then each unit's state it reached alone, and
    /// takes the mark away; a start not marked, or with no cluster's data,
    /// says nothing of it; one whose mark cannot be read says why and is
    /// not alone (docs/boot/testd.md). Technique: decision table over the
    /// mark -- set, taken, unreadable, no place for it -- with stand-ins
    /// for `zfs` and `systemctl` and a journal that has every start,
    /// `echo`. Oracle: the specification's lines, in their order.
    #[test]
    fn a_start_marked_alone_says_so_and_what_it_reached_before_any_claim() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (data, log) = (directory.path().join("k3s"), directory.path().join("log"));
        std::fs::create_dir(&data).expect("the cluster's data");
        let zfs = pool(directory.path(), &log);
        let systemctl = stand_in(directory.path(), "systemctl", "echo active\n");
        let machine = Machine {
            data: data.to_str().expect("a path in UTF-8"),
            zfs: &zfs,
            systemctl: &systemctl,
            journalctl: "echo",
        };
        let said = RefCell::new(Vec::<String>::new());
        let say = |line: &str| said.borrow_mut().push(line.to_owned());
        marked(&machine).expect("marked");
        assert!(this_start(&machine, &say), "marked alone");
        let mut expected = vec![format!("TESTD alone\t{THE_CLUSTER_AWAY}")];
        expected.extend(ALONE_STATES.map(|(unit, _)| format!("TESTD state {unit}\tactive")));
        assert_eq!(said.take(), expected);
        assert!(!this_start(&machine, &say), "the mark taken away");
        assert_eq!(said.take(), Vec::<String>::new());
        let nowhere = Machine {
            data: "/nonexistent/k3s",
            ..machine
        };
        assert!(!this_start(&nowhere, &say), "no cluster's data");
        assert_eq!(said.take(), Vec::<String>::new());
        let refusing = stand_in(directory.path(), "refusing", "echo 'no pool' >&2\nexit 1\n");
        let unreadable = Machine {
            zfs: &refusing,
            ..machine
        };
        assert!(!this_start(&unreadable, &say), "an unread mark");
        assert_eq!(
            said.take(),
            [format!(
                "TESTD alone unread\t{refusing} list -H -o name {}: no pool",
                machine.data
            )]
        );
    }
}
