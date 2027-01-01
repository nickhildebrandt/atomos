// SPDX-License-Identifier: Apache-2.0

//! What `atomos test --measure reconnects` measures around the
//! disturbances, judged by nothing (the block podbridge; roadmap M5.157,
//! to be measured again by M5.9): the SYNs to and from the API servers'
//! port counted on the machine from just before another member of its
//! cluster goes on; and before a server of a cluster reboots, on it and on
//! every other member around a restart of its k3s, a pod containerd does
//! not hold read after that restart, and on the other members again
//! around the reboot (docs/boot/testd.md, `reconnects` and `stale`). A run
//! not asked for it measures none of it.

use std::time::Duration;

use anyhow::Error;
use atomos_monotonic::{Clock as _, Monotonic};

use super::{RECOVERING, Server};
use crate::testing::qemu::{Asked, Running};
use crate::testing::report;

/// How long after a member goes on the SYNs `image` sends to the API
/// servers and receives are counted: the minute `atomos_config::openings`'
/// `MEMBER_RECONNECTS` stands for (the block podbridge); and how long they
/// are counted on after the round that follows a reboot.
pub(super) const RECONNECTING: Duration = Duration::from_mins(1);

/// How long a daemon is given to begin the count, and to read it: nft is
/// given half a minute each time, and a read runs it twice.
const COUNTED_WITHIN: Duration = Duration::from_secs(75);

/// `image`'s daemon asked to count the SYNs to and from the API servers'
/// port (`reconnects start`), the member brought `back`, and the count read
/// `window` after (`reconnects read`): what the daemon measured, or why
/// not, as the run's log notes it -- judged by nothing.
///
/// # Errors
///
/// As `back`.
pub(super) fn counted_back(
    image: &mut dyn Asked,
    back: &dyn Fn() -> Result<(), Error>,
    window: Duration,
) -> Result<Vec<String>, Error> {
    let begun = count_begun(image);
    back()?;
    let lines = match begun {
        Ok(()) => {
            // The while the member's reconnects are counted over, which no
            // event ends.
            Monotonic.pause(window);
            measured(
                image,
                &format!("reconnects read {}", window.as_secs()),
                ("reconnects", "read"),
                COUNTED_WITHIN,
            )?
            .0
        }
        Err(why) => vec![why],
    };
    Ok(lines
        .into_iter()
        .map(|line| format!("measured once another member went on: {line}"))
        .collect())
}

/// What a daemon's line says it measured, after this (docs/boot/testd.md,
/// `reconnects` and `stale`).
const MEASURED: &str = "TESTD podbridge: ";

/// `machine`'s daemon asked to begin its count of the SYNs to and from the
/// API servers' port (`reconnects start`).
///
/// # Errors
///
/// Why it did not, as the run's log notes it.
fn count_begun(machine: &mut dyn Asked) -> Result<(), String> {
    match measured(
        machine,
        "reconnects start",
        ("reconnects", "start"),
        COUNTED_WITHIN,
    ) {
        Ok((_, true)) => Ok(()),
        Ok((why, false)) => Err(why.join("; ")),
        Err(error) => Err(format!(
            "reconnects start: {}",
            atomos_error::said(error.as_ref())
        )),
    }
}

/// `machine`'s daemon told `line`, and given `patience` for its answer,
/// `TESTD <word> <what>`: each line it said before that of what it
/// measured, after [`MEASURED`] -- and why not, where the answer says it or
/// none came in time -- and whether the answer says it was done.
///
/// # Errors
///
/// What it said breaks what it is held to ([`Asked::said`]).
fn measured(
    machine: &mut dyn Asked,
    line: &str,
    (word, what): (&str, &str),
    patience: Duration,
) -> Result<(Vec<String>, bool), Error> {
    let from = machine.said()?.len();
    let Ok(answer) = machine.told(line, patience, &|said| {
        report::done(said, word, what).is_some()
    }) else {
        return Ok((
            vec![format!("{line}: no answer within {} s", patience.as_secs())],
            false,
        ));
    };
    let said = machine.said()?;
    let mut lines: Vec<String> = said
        .get(from..)
        .unwrap_or_default()
        .lines()
        .filter_map(|said| {
            said.split_once(MEASURED)
                .map(|(_, measured)| measured.to_owned())
        })
        .collect();
    let done = report::done(&answer, word, what);
    if let Some(Err(why)) = &done {
        lines.push(format!("{line}: {why}"));
    }
    Ok((lines, done == Some(Ok(()))))
}

/// How long after k3s started again on the image a pod containerd does
/// not hold is read, and the SYNs around the restart counted until
/// ([`restarted`]): containerd starts with k3s, and a `GC` it sends at its
/// start or a while after falls within (the block podbridge).
pub(super) const COLLECTING: Duration = Duration::from_mins(3);

/// How long the image's daemon is given to restart k3s: as long as
/// systemctl waits for its start, and half a minute for its line.
const RESTARTED: Duration =
    atomos_test_world::steps::RESTARTING.saturating_add(Duration::from_secs(30));

/// How long a daemon is given to make a pod by k3s's chain of CNI
/// plugins, or to read and take it away: half a minute for each command of
/// its namespace's and nft's, a minute for each plugin's `ADD` and `DEL`,
/// two of each where an `ADD` fails.
const ATTACHED_WITHIN: Duration = Duration::from_mins(6);

/// A machine of a cluster by its name, as a measurement asks it.
pub(super) type Named<'m> = (String, &'m mut dyn Asked);

/// `machines` by their names, as a measurement asks them.
pub(super) fn named<'m>(machines: impl Iterator<Item = &'m mut Running>) -> Vec<Named<'m>> {
    machines
        .map(|machine| {
            let name = machine.name().to_owned();
            (name, machine as &mut dyn Asked)
        })
        .collect()
}

/// `lines` measured `around` something on the machine `name`, as the run's
/// log notes them.
fn noted_as(around: &str, name: &str, lines: Vec<String>) -> Vec<String> {
    lines
        .into_iter()
        .map(|line| format!("{around}, on {name}: {line}"))
        .collect()
}

/// Each of `machines` asked to begin its count ([`count_begun`]): whether
/// each did, and why not of each that did not, as the run's log notes it
/// `around` what is counted.
fn counts_begun(machines: &mut [Named<'_>], around: &str) -> (Vec<bool>, Vec<String>) {
    let mut noted = Vec::new();
    let begun = machines
        .iter_mut()
        .map(|(name, machine)| {
            count_begun(&mut **machine)
                .map_err(|why| noted.extend(noted_as(around, name, vec![why])))
                .is_ok()
        })
        .collect();
    (begun, noted)
}

/// Before the image reboots (the block podbridge), measured and judged by
/// nothing: the SYNs to and from the API servers' port counted on each of
/// `machines` -- the image first, each other member of its cluster after
/// it -- around a restart of the image's k3s, containerd restarted with
/// it, until `collecting` after k3s started again ([`COLLECTING`]); and a
/// pod containerd does not hold made on the image before the restart and
/// read then: whether a `GC` took its file away. What each daemon
/// measured, and why not where it did not, as the run's log notes it. A
/// daemon that did not begin its count, or make the pod, is not asked to
/// read it; a k3s that did not restart is said, and the reboot goes on.
///
/// # Errors
///
/// What a machine said breaks what it is held to ([`Asked::said`]).
fn restarted(machines: &mut [Named<'_>], collecting: Duration) -> Result<Vec<String>, Error> {
    let origin = std::time::Instant::now();
    let Some((image, members)) = machines.split_first_mut() else {
        return Ok(Vec::new());
    };
    let name = image.0.clone();
    let around = format!("measured around a restart of k3s on {name}");
    // The image's count begun first, each other member's after it.
    let (mut begun, mut noted) = counts_begun(std::slice::from_mut(image), &around);
    let (theirs, not_theirs) = counts_begun(members, &around);
    begun.extend(theirs);
    noted.extend(not_theirs);
    let (attached, made) = measured(
        &mut *image.1,
        "stale attach",
        ("stale", "attach"),
        ATTACHED_WITHIN,
    )?;
    noted.extend(noted_as(&around, &name, attached));
    let k3s = atomos_config::project::K3S_UNIT;
    let (refused, restarted) = measured(
        &mut *image.1,
        &format!("restart {k3s}"),
        ("restarted", k3s),
        RESTARTED,
    )?;
    noted.extend(noted_as(&around, &name, refused));
    if restarted {
        noted.push(format!(
            "{around}: k3s started again {} s after the count began, the count read {} s after \
             that",
            origin.elapsed().as_secs(),
            collecting.as_secs()
        ));
    }
    let made_at = std::time::Instant::now();
    // The while a GC may come in and the members reconnect, which no event
    // ends.
    Monotonic.pause(collecting);
    noted.extend(counts_read(
        machines,
        &begun,
        (&around, origin.elapsed().as_secs()),
    )?);
    if let (Some((_, image)), true) = (machines.first_mut(), made) {
        let (read, _) = measured(
            &mut **image,
            &format!("stale read {}", made_at.elapsed().as_secs()),
            ("stale", "read"),
            ATTACHED_WITHIN,
        )?;
        noted.extend(noted_as(&around, &name, read));
    }
    Ok(noted)
}

/// Each of `machines` whose count was `begun` asked to read it, said as
/// counted over `seconds` `around` something (`reconnects read`): what each
/// measured, or why not, as the run's log notes it.
///
/// # Errors
///
/// What a machine said breaks what it is held to ([`Asked::said`]).
fn counts_read(
    machines: &mut [Named<'_>],
    begun: &[bool],
    (around, seconds): (&str, u64),
) -> Result<Vec<String>, Error> {
    let mut noted = Vec::new();
    for ((name, machine), _) in machines.iter_mut().zip(begun).filter(|(_, begun)| **begun) {
        let (lines, _) = measured(
            &mut **machine,
            &format!("reconnects read {seconds}"),
            ("reconnects", "read"),
            COUNTED_WITHIN,
        )?;
        noted.extend(noted_as(around, name, lines));
    }
    Ok(noted)
}

/// What is measured on the other members around the reboot of `image`,
/// until its daemon begins again -- before it asks its first round, whose
/// claims make connections of their own to the other servers (the pods'
/// share's, `k3s:pods_share`, many to the first that answers) -- as the
/// run's log notes it.
fn until_its_round(image: &str) -> String {
    format!("measured around the reboot of {image}, until its daemon began again, before its round")
}

/// What is measured on the other members during the first round of
/// `image` after its reboot and [`RECONNECTING`] after it, its claims'
/// connections among it, as the run's log notes it.
pub(super) fn its_round(image: &str) -> String {
    format!("measured during the first round of {image} after its reboot, and a minute after")
}

/// The image, `name`, rebooted (the block podbridge): where it is a server
/// of a cluster beside other `members`, measured before as
/// [`before_the_reboot`] measures (`collecting` after k3s's restart), the
/// counts begun on the members then read once its daemon begins again --
/// its first line, `TESTD early-tasks`, said before it asks any claim --
/// and begun again, for its first round ([`afterwards`](super::afterwards)): what was
/// measured, as the run's log notes it, and the counts begun. A daemon
/// that does not begin again within [`RECOVERING`](super::RECOVERING) is said, and its
/// members' counts read after its round.
///
/// # Errors
///
/// Where the image cannot be told to reboot, its hypervisor cannot be
/// asked, or as [`before_the_reboot`].
pub(super) fn rebooted(
    (name, image): (&str, &mut dyn Server),
    members: &mut [Named<'_>],
    collecting: Duration,
) -> Result<(Vec<String>, Option<Begun>), Error> {
    let (mut measured, begun) = {
        let asked: &mut dyn Asked = &mut *image;
        let mut cluster: Vec<Named<'_>> = vec![(name.to_owned(), asked)];
        for (name, member) in members.iter_mut() {
            // Each reborrowed for the while of the measurement alone.
            let member: &mut dyn Asked = &mut **member;
            cluster.push((name.clone(), member));
        }
        before_the_reboot(&mut cluster, collecting)?
    };
    image.reboots_in_place(true)?;
    let from = image.said()?.len();
    image.tell("reboot")?;
    let Some(begun) = begun else {
        return Ok((measured, None));
    };
    let prefix = atomos_test_world::early::PREFIX;
    if image
        .until("its daemon beginning again", RECOVERING, &|said| {
            said.get(from..)
                .is_some_and(|since| since.lines().any(|line| line.contains(prefix)))
        })
        .is_err()
    {
        measured.push(format!(
            "{}: its daemon did not begin again within {} s; read after its round",
            until_its_round(name),
            RECOVERING.as_secs()
        ));
        return Ok((measured, Some(begun)));
    }
    measured.extend(rebooted_read(
        &until_its_round(name),
        members,
        begun,
        Duration::ZERO,
    )?);
    let from = std::time::Instant::now();
    let (begun, noted) = counts_begun(members, &its_round(name));
    Ok((measured, Some((from, begun, noted))))
}

/// Where the counts of the other members of a cluster were begun before a
/// reboot, whether each was, and why not of each that was not.
pub(super) type Begun = (std::time::Instant, Vec<bool>, Vec<String>);

/// Before the image, the first of `cluster`, reboots, where it is a server
/// of a cluster beside the others (the block podbridge): what was measured
/// around a restart of its k3s ([`restarted`], until `collecting` after
/// it), and the count begun again on each of the others, for the reboot
/// ([`rebooted_read`]) -- nothing where it is no member of a cluster.
///
/// # Errors
///
/// As [`restarted`].
fn before_the_reboot(
    cluster: &mut [Named<'_>],
    collecting: Duration,
) -> Result<(Vec<String>, Option<Begun>), Error> {
    let Some(((image, _), members)) = cluster.split_first_mut() else {
        return Ok((Vec::new(), None));
    };
    if members.is_empty() {
        return Ok((Vec::new(), None));
    }
    let around = until_its_round(image);
    let measured = restarted(cluster, collecting)?;
    let from = std::time::Instant::now();
    let (begun, noted) = counts_begun(cluster.get_mut(1..).unwrap_or_default(), &around);
    Ok((measured, Some((from, begun, noted))))
}

/// `settling` more for the connections that follow ([`RECONNECTING`], once
/// the image's first round after its reboot was answered; none as its
/// daemon begins again, before that round), and each other member of its
/// cluster, `members`, whose count was `begun` asked to read it: what each
/// measured `around` something, and why not of each that did not, as the
/// run's log notes it.
///
/// # Errors
///
/// As [`counts_read`].
pub(super) fn rebooted_read(
    around: &str,
    members: &mut [Named<'_>],
    (from, begun, mut noted): Begun,
    settling: Duration,
) -> Result<Vec<String>, Error> {
    // The while the members reconnect to the image after its round, which
    // no event ends.
    Monotonic.pause(settling);
    noted.extend(counts_read(
        members,
        &begun,
        (around, from.elapsed().as_secs()),
    )?);
    Ok(noted)
}

#[cfg(test)]
mod tests {
    //! What the reconnects' measurement asks of each daemon, and what it
    //! notes of their answers, with daemons of the test's own.

    use super::super::tests::{Done, Restarted, Scripted};

    /// Verifies: M5.157. Technique: partition. Oracle: specification.
    /// Inputs: the daemon's answers to the start and the read. Decided by:
    /// the daemon's own lines, `TESTD reconnects start` and `TESTD reconnects
    /// read` (docs/boot/testd.md).
    ///
    /// The SYNs the machine sends to the API servers and receives counted from
    /// just before another member goes on, read a while after, and noted, never
    /// judged: a count not begun or not read is noted with why.
    #[test]
    fn a_member_s_reconnects_are_counted_over_the_while_after_it_goes_on() {
        let back = std::cell::Cell::new(0);
        let going_on = || -> Result<(), anyhow::Error> {
            back.set(back.get() + 1);
            Ok(())
        };
        let zero = std::time::Duration::ZERO;
        let went_on = "measured once another member went on";
        let mut counting = Scripted::saying(&[
            "TESTD reconnects start\n",
            "TESTD podbridge: SYNs sent to port 6443 of any address within 0 s: 3\n\
             TESTD reconnects read\n",
        ]);
        assert_eq!(
            super::counted_back(&mut counting, &going_on, zero).expect("counted"),
            [format!(
                "{went_on}: SYNs sent to port 6443 of any address within 0 s: 3"
            )]
        );
        assert_eq!(counting.told, ["reconnects start", "reconnects read 0"]);
        // A daemon that does not begin the count: the member brought back all
        // the same, nothing read, and why noted.
        for (answers, why) in [
            (
                &["TESTD reconnects start\tno nft\n"][..],
                "reconnects start: no nft",
            ),
            (&[][..], "reconnects start: no answer within 75 s"),
        ] {
            let mut uncounted = Scripted::saying(answers);
            assert_eq!(
                super::counted_back(&mut uncounted, &going_on, zero).expect("back"),
                [format!("{went_on}: {why}")]
            );
            assert_eq!(uncounted.told, ["reconnects start"]);
        }
        assert_eq!(back.get(), 3);
        // A read not answered, or answered with why not, is noted; a member
        // not brought back fails.
        for (answers, why) in [
            (&["TESTD reconnects start\n"][..], "no answer within 75 s"),
            (
                &[
                    "TESTD reconnects start\n",
                    "TESTD reconnects read\tno such table\n",
                ][..],
                "no such table",
            ),
        ] {
            let mut unread = Scripted::saying(answers);
            assert_eq!(
                super::counted_back(&mut unread, &going_on, zero).expect("read"),
                [format!("{went_on}: reconnects read 0: {why}")]
            );
        }
        let mut stuck = Scripted::saying(&["TESTD reconnects start\n"]);
        assert_eq!(
            super::counted_back(&mut stuck, &|| Err(anyhow::anyhow!("not back")), zero)
                .expect_err("not back")
                .to_string(),
            "not back"
        );
        assert_eq!(stuck.told, ["reconnects start"]);
    }

    /// Verifies: M5.157. Technique: partition. Oracle: specification.
    /// Decided by: the machine's own refusal, as `Running::said` says it.
    ///
    /// A count the daemon could not be asked to begin is noted with why, the
    /// member brought back all the same and nothing read; here a machine
    /// whose boot went on without its kernel's verdict of Secure Boot, which
    /// is read no further (decisions 0063 and 0102).
    #[test]
    fn a_count_on_a_machine_that_cannot_be_read_is_not_begun_and_said_with_why() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let serial = temporary.path().join("serial.log");
        crate::testing::qemu::tests::said_on(
            &serial,
            "BdsDxe: starting Boot0001\nTESTD summary 1 answered, 0 failed\n",
        )
        .expect("what it said");
        let mut unread =
            crate::testing::qemu::tests::running_on_a_stand_in(temporary.path(), serial);
        let back = std::cell::Cell::new(false);
        let going_on = || -> Result<(), anyhow::Error> {
            back.set(true);
            Ok(())
        };
        let noted = super::counted_back(&mut unread, &going_on, std::time::Duration::ZERO)
            .expect("brought back");
        assert!(back.get(), "the member brought back");
        assert_eq!(noted.len(), 1, "{noted:?}");
        assert!(
            noted.first().is_some_and(|line| line.starts_with(
                "measured once another member went on: reconnects start: gw: the machine went as \
                 far as \"TESTD summary 1 answered, 0 failed\" without its kernel saying"
            )),
            "{noted:?}"
        );
        drop(unread);
    }

    /// A server of a cluster beside two others, as the measurements around its
    /// k3s's restart and its reboot ask them: its daemon's answers, then each
    /// member's (the block podbridge).
    fn the_cluster() -> [Scripted; 3] {
        [
            Scripted::saying(&[
                "TESTD reconnects start\n",
                "TESTD podbridge: an attachment containerd does not hold, made: atomos-pod-stale eth0 \
                 10.42.1.9\nTESTD stale attach\n",
                "TESTD restarted k3s.service\n",
                "TESTD podbridge: SYNs sent to port 6443 of any address within 0 s: 40\n\
                 TESTD reconnects read\n",
                "TESTD podbridge: the attachment containerd does not hold, 0 s after it was made: its \
                 file kept, its element kept\nTESTD stale read\n",
                "TESTD rebooting\nTESTD early-tasks journal=9441 default=9441\n",
            ]),
            Scripted::saying(&[
                "TESTD reconnects start\n",
                "TESTD podbridge: SYNs received at port 6443 from 10.9.1.12 within 0 s: 41, of 39 \
                 connections; at most 30 in a second, 41 in ten seconds\nTESTD reconnects read\n",
                "TESTD reconnects start\n",
                "TESTD podbridge: SYNs sent to 10.9.1.12:6443 within 0 s: 9, of 4 connections; at \
                 most 3 in a second, 9 in ten seconds\nTESTD reconnects read\n",
                "TESTD reconnects start\n",
                "TESTD podbridge: SYNs received at port 6443 from 10.9.1.12 within 0 s: 100, of 100 \
                 connections; at most 40 in a second, 70 in ten seconds\nTESTD reconnects read\n",
            ]),
            Scripted::saying(&[
                "TESTD reconnects start\tno nft\n",
                "TESTD reconnects start\tno nft\n",
                "TESTD reconnects start\tno nft\n",
            ]),
        ]
    }

    /// Verifies: M5.157. Technique: scenario. Oracle: specification.
    /// Inputs: with a member whose counts do not begin. Decided by: the
    /// daemon's own lines (docs/boot/testd.md, `reconnects`, `stale`,
    /// `restart`, `reboot`, "Its transcript").
    ///
    /// (its review's finding 3, and the coordinator's ruling that the reboot's
    /// window ends before the image's round) -- before a server of a cluster
    /// reboots, the SYNs to and from the API servers counted on it and on every
    /// other member around a restart of its k3s, and a pod containerd does not
    /// hold made before the restart and read after it; then the count begun
    /// again on the others, read as the rebooted server's daemon begins again,
    /// before its round, and begun once more for that round; each daemon's
    /// measurement, and why not, noted by its machine's name, judged by
    /// nothing.
    #[test]
    fn around_a_restart_of_k3s_and_a_reboot_the_cluster_s_syns_and_a_stale_pod_are_read() {
        let [line, mut counting, mut uncounted] = the_cluster();
        let done = Done::default();
        let mut image = Restarted {
            line,
            done: &done,
            within: Vec::new(),
        };
        let mut members = [
            ("node1".to_owned(), &mut counting as &mut dyn super::Asked),
            ("node3".to_owned(), &mut uncounted as &mut dyn super::Asked),
        ];
        let zero = std::time::Duration::ZERO;
        let (noted, begun) =
            super::rebooted(("node2", &mut image), &mut members, zero).expect("measured");
        let around = "measured around a restart of k3s on node2";
        let until = "measured around the reboot of node2, until its daemon began again, before its \
                     round";
        let round = "measured during the first round of node2 after its reboot, and a minute after";
        assert_eq!(noted.len(), 8, "{noted:#?}");
        assert_eq!(
            noted.get(..2),
            Some(
                &[
                    format!("{around}, on node3: reconnects start: no nft"),
                    format!(
                        "{around}, on node2: an attachment containerd does not hold, made: \
                         atomos-pod-stale eth0 10.42.1.9"
                    ),
                ][..]
            )
        );
        assert!(
            noted.get(2).is_some_and(|line| line
                .starts_with(&format!("{around}: k3s started again "))
                && line.ends_with(" s after the count began, the count read 0 s after that")),
            "{noted:#?}"
        );
        assert_eq!(
            noted.get(3..),
            Some(
                &[
                    format!(
                        "{around}, on node2: SYNs sent to port 6443 of any address within 0 s: 40"
                    ),
                    format!(
                        "{around}, on node1: SYNs received at port 6443 from 10.9.1.12 within 0 s: \
                         41, of 39 connections; at most 30 in a second, 41 in ten seconds"
                    ),
                    format!(
                        "{around}, on node2: the attachment containerd does not hold, 0 s after it \
                         was made: its file kept, its element kept"
                    ),
                    format!("{until}, on node3: reconnects start: no nft"),
                    format!(
                        "{until}, on node1: SYNs sent to 10.9.1.12:6443 within 0 s: 9, of 4 \
                         connections; at most 3 in a second, 9 in ten seconds"
                    ),
                ][..]
            )
        );
        let begun = begun.expect("the count begun for its round");
        assert_eq!(begun.1, [true, false]);
        assert_eq!(
            begun.2,
            [format!("{round}, on node3: reconnects start: no nft")]
        );
        assert_eq!(
            super::rebooted_read(round, &mut members, begun, zero).expect("read"),
            [
                format!("{round}, on node3: reconnects start: no nft"),
                format!(
                    "{round}, on node1: SYNs received at port 6443 from 10.9.1.12 within 0 s: 100, of \
                     100 connections; at most 40 in a second, 70 in ten seconds"
                ),
            ]
        );
        assert_eq!(
            *done.borrow(),
            [
                "told reconnects start",
                "told stale attach",
                "told restart k3s.service",
                "told reconnects read 0",
                "told stale read 0",
                "image reboots in place",
                "told reboot",
            ]
        );
        assert_eq!(
            counting.told,
            ["reconnects start", "reconnects read 0"].repeat(3)
        );
        assert_eq!(uncounted.told, ["reconnects start"; 3]);
    }

    /// Verifies: M5.157. Technique: partition. Oracle: specification.
    /// Decided by: the daemon's own lines (docs/boot/testd.md, `reboot`, "Its
    /// transcript").
    ///
    /// (the coordinator's ruling that the reboot's window ends before the
    /// image's round) -- a server whose daemon does not begin again within its
    /// patience is said, the members' counts left to be read after its round; a
    /// machine of no cluster is rebooted, nothing measured.
    #[test]
    fn a_rebooted_daemon_not_begun_again_is_said_and_a_server_of_no_cluster_measures_nothing() {
        let done = Done::default();
        let zero = std::time::Duration::ZERO;
        let until = "measured around the reboot of node2, until its daemon began again, before its \
                     round";
        let [_, mut counting, mut uncounted] = the_cluster();
        let mut silent = Restarted {
            line: Scripted::saying(&[]),
            done: &done,
            within: Vec::new(),
        };
        let mut members = [
            ("node1".to_owned(), &mut counting as &mut dyn super::Asked),
            ("node3".to_owned(), &mut uncounted as &mut dyn super::Asked),
        ];
        let (noted, begun) =
            super::rebooted(("node2", &mut silent), &mut members, zero).expect("rebooted");
        assert_eq!(
            noted.last(),
            Some(&format!(
                "{until}: its daemon did not begin again within 300 s; read after its round"
            ))
        );
        assert!(begun.is_some_and(|begun| begun.1 == [true, false]));
        // Of no cluster: rebooted, nothing measured.
        let mut alone = Restarted {
            line: Scripted::saying(&[]),
            done: &done,
            within: Vec::new(),
        };
        let (noted, begun) = super::rebooted(("gw", &mut alone), &mut [], zero).expect("rebooted");
        assert!(noted.is_empty() && begun.is_none(), "{noted:?}");
        assert_eq!(
            done.borrow().last().map(String::as_str),
            Some("told reboot")
        );
    }

    /// Verifies: M5.157. Technique: fault-injection. Oracle: specification.
    /// Decided by: the daemon's own lines (docs/boot/testd.md).
    ///
    /// As above, a daemon that does not make the pod is not asked to read it, a
    /// k3s that was not restarted is noted, the counts read all the same; and a
    /// machine of no cluster is measured nothing.
    #[test]
    fn a_pod_not_made_is_not_read_and_a_k3s_not_restarted_is_said() {
        let around = "measured around a restart of k3s on node2";
        let mut unmade = Scripted::saying(&[
            "TESTD reconnects start\n",
            "TESTD stale attach\tip refused\n",
            "TESTD restarted k3s.service\tsystemctl restart k3s.service exited with 1\n",
            "TESTD reconnects read\n",
        ]);
        let noted = super::restarted(
            &mut [("node2".to_owned(), &mut unmade as &mut dyn super::Asked)],
            std::time::Duration::ZERO,
        )
        .expect("measured");
        assert_eq!(
            noted,
            [
                format!("{around}, on node2: stale attach: ip refused"),
                format!(
                    "{around}, on node2: restart k3s.service: systemctl restart k3s.service exited \
                     with 1"
                ),
            ]
        );
        assert_eq!(
            unmade.told,
            [
                "reconnects start",
                "stale attach",
                "restart k3s.service",
                "reconnects read 0"
            ]
        );
        assert_eq!(
            super::restarted(&mut [], std::time::Duration::ZERO).expect("none"),
            Vec::<String>::new()
        );
        let mut alone = Scripted::saying(&[]);
        for cluster in [
            &mut [][..],
            &mut [("gw".to_owned(), &mut alone as &mut dyn super::Asked)][..],
        ] {
            let (noted, begun) =
                super::before_the_reboot(cluster, std::time::Duration::ZERO).expect("nothing");
            assert!(noted.is_empty() && begun.is_none(), "{noted:?}");
        }
        assert!(alone.told.is_empty(), "{:?}", alone.told);
        // A machine under QEMU, named as the project names it.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut member = crate::testing::qemu::tests::unaskable(temporary.path());
        let named = super::named(std::iter::once(&mut member));
        assert_eq!(
            named
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            ["gw"]
        );
    }
}
