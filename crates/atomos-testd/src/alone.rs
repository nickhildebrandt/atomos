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

use atomos_test_world::answer::{ALONE_STATES, THE_CLUSTER_AWAY, Takes, VOTER_WAITED};

use crate::answer::{self, Answer, Asking};
use crate::claim::Claim;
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

/// How long each of `zfs`'s commands is given: one property of one
/// dataset, read or written at once.
const PATIENCE: Duration = Duration::from_secs(30);

/// Whether `claim` is its cluster's: one of k3s's, or an attack that takes
/// this server's voter -- what a start with no other member cannot ask.
pub(crate) fn the_clusters(claim: &Claim) -> bool {
    claim.id.starts_with("k3s:")
        || (claim.attack() && claim.fields.first().map(String::as_str) == Some(Takes::Voter.word()))
}

/// `ask`, where the start is not `alone`; where it is, each claim of its
/// cluster's said to be asked elsewhere ([`THE_CLUSTER_AWAY`]) and not
/// asked.
pub(crate) fn asking(
    alone: bool,
    ask: impl Fn(&Claim, &Asking) -> Answer,
) -> impl Fn(&Claim, &Asking) -> Answer {
    move |claim, asking| {
        if alone && the_clusters(claim) {
            Answer::Elsewhere(THE_CLUSTER_AWAY)
        } else {
            ask(claim, asking)
        }
    }
}

/// The next start marked as alone, on [`DATA`]'s dataset.
///
/// # Errors
///
/// Where the machine keeps no cluster's data on a dataset, or `zfs` did not
/// set the property: said, and nothing started again.
pub(crate) fn marked() -> Result<(), String> {
    let dataset = dataset_of(DATA)?;
    zfs(&["set", &format!("{MARK}={MARKED}"), &dataset]).map(drop)
}

/// Whether this start was marked as alone -- the mark taken away at once,
/// so that the start after asks everything again. A machine with no
/// cluster's data is never alone; a mark that cannot be read or taken away
/// is said, and the start is not taken as alone.
pub(crate) fn taken() -> Result<bool, String> {
    if !Path::new(DATA).exists() {
        return Ok(false);
    }
    let dataset = dataset_of(DATA)?;
    let value = zfs(&["get", "-H", "-o", "value", MARK, &dataset])?;
    if value.trim() != MARKED {
        return Ok(false);
    }
    zfs(&["inherit", MARK, &dataset])?;
    Ok(true)
}

/// The dataset `path` is on, as `zfs list` names it for a path.
fn dataset_of(path: &str) -> Result<String, String> {
    let name = zfs(&["list", "-H", "-o", "name", path])?;
    let name = name.trim();
    if name.is_empty() || name.contains(char::is_whitespace) {
        return Err(format!("{path} is on no one dataset: {name:?}"));
    }
    Ok(name.to_owned())
}

/// `zfs` with `arguments`, within [`PATIENCE`]: what it printed.
fn zfs(arguments: &[&str]) -> Result<String, String> {
    let argv: Vec<&str> = std::iter::once("zfs")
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
pub(crate) fn state(unit: &str) -> String {
    let read = answer::output_within(
        &[
            "systemctl",
            "show",
            "--property=ActiveState",
            "--value",
            unit,
        ],
        PATIENCE,
    )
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
pub(crate) fn at_the_start() -> Vec<String> {
    said_at_the_start(JOURNALCTL, REACHED_WITHIN, state)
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
pub(crate) fn ready(unit: &str) -> Result<(), String> {
    started(JOURNALCTL, unit, VOTER_WAITED)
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
    use std::time::Duration;

    use super::{
        Answer, Asking, Claim, DATA, THE_CLUSTER_AWAY, asking, started, stated, the_clusters,
    };

    fn claim(id: &str, kind: &str, fields: &[&str]) -> Claim {
        Claim {
            id: id.to_owned(),
            origin: "atomos.project.yaml: sites.cluster:14".to_owned(),
            live: true,
            kind: kind.to_owned(),
            fields: fields.iter().map(|field| (*field).to_owned()).collect(),
        }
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
        let alone = asking(true, asked);
        let started = asking(false, asked);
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
        let why = started("true", "k3s.service", Duration::ZERO).expect_err("no entry");
        assert!(
            why.contains("MESSAGE_ID=39f53479d3a045ac8e11786248231fbf")
                && why.contains("UNIT=k3s.service"),
            "{why}"
        );
    }
}
