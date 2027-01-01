// SPDX-License-Identifier: Apache-2.0

//! A pool created at the machine's first start (Q-370), before its import,
//! on the members [`atomos_pools_model::creation`] decides -- nothing where
//! its GUID is kept, whether or not its disks are there: a pool whose GUID
//! is kept is never created again -- with the pool's properties the unit
//! gives, laid out as [`atomos_pools_model::layout`] lays it out, and its
//! GUID kept on the ESP before it is imported ([`atomos_pools_model::kept`]).
//! Never forced: a member that holds anything but this machine's own pool
//! is never written over, and [`atomos_pools_model::creation`] refuses it;
//! each member is looked at once more, opened alone, right before libzfs is
//! handed it ([`atomos_pools_model::readied`]), for `zpool_create()` looks at
//! nothing a device holds -- that look is `zpool create`'s own.
//! Nothing of the pool is mounted; its root dataset carries the record of
//! the datasets it was given from its creation on, its root alone
//! ([`atomos_pools_model::datasets`]); its other properties are the
//! import's to set, at every start, before any dataset of it is made.
//!
//! A start cut short at any change is finished by the next: labels a
//! creation wrote and never committed are cleared and the pool created
//! again, and a pool committed whose GUID was not kept is this machine's
//! (`made`) and kept then: a kill at any instant is such a cut, and so
//! finished (`a_creation_killed_between_any_two_of_its_steps_is_finished_by_the_next_start`;
//! on a real disk under OpenZFS, the creation's process killed after each
//! of its acts,
//! `a_creation_on_a_real_disk_killed_between_any_two_acts_is_finished_by_the_next_start`).
//! A member missing is waited for as the kernel makes its node in `/dev`,
//! told by the one watch of the file system, atomos-event-loop's
//! `FileWatch` (inotify(7)) -- never looked for again on a timer and never
//! by a pause: the watch laid before the members are looked at again, so
//! that a disk whose node comes between a look and the wait is told, and
//! waited on in one wait with the stop and the patience's deadline
//! ([`Held`]). A look after a node came that cannot read it yet waits for
//! the next (`atomos_pools_model::decided`).
//!
//! A stop is held off where systemd waits for it. The program is the first
//! process of a PID namespace of its own (`PrivatePIDs=yes`), which takes
//! no `SIGTERM` it does not ask for, so the act holds it off from its start
//! and asks for it itself: while a member is waited for -- which member it
//! is said at the notice level as the wait begins, and whenever that
//! changes -- in the same wait, the act then ending with nothing written,
//! said at the journal's info level;
//! and once the pool is created and its GUID kept, said there too -- never
//! between, while labels are cleared or the pool is created. A stop thus
//! waits a fraction of a second, bounded by systemd's stop timeout of the
//! unit, its default of 90 seconds, after which systemd kills it and fails
//! the unit at the error level: a creation that hangs, on a dying disk, is
//! said as an error, as every creation that fails is. systemd 257 does not
//! always wait: it takes the namespace's first process for none of its own
//! children where it reads the process's number before the executor that
//! forked it has ended (`service_set_main_pidref()`; each of 20 starts by
//! hand on an idle machine, measured), and of a program alone in its unit,
//! as this one is, it then sends `SIGKILL` right after `SIGTERM`
//! (`unit_kill_context_one()`, `unit_kill_context()`): the stop is a kill
//! at any instant, which the next start finishes -- until systemd 263,
//! which hands the process over as its own child (roadmap M24.79).

use std::path::Path;
use std::time::Instant;

use atomos_error::said;
use atomos_event_loop::{EventLoop, FileChange, FileWatch, Signals, TimeoutAction, Timer};
use atomos_journal::Priority;
use atomos_journal::message::pools::{
    POOL_CREATE_STOPPED, POOL_CREATE_WAITING, POOL_CREATED_AFTER_STOP, POOL_CREATING,
    POOL_GUID_KEPT_LATE,
};
use atomos_pools_model::acts::Told;
use atomos_pools_model::datasets::{PROPERTY, Record};
use atomos_pools_model::{Creation, Machine, Noticed, PATIENCE, Pool, Woken};
use atomos_syscall_process::process::Signal;
use atomos_zfs::Zfs;
use atomos_zfs::pool::{BUSY_WHOLE, napped};
use atomos_zfs_model::vdev;

/// The pool `pool` created where the machine did not create it before,
/// each of `properties` -- a name and its value -- one of the pool's own,
/// its block shift its members' disks' ([`atomos_pools_model::ashift`]),
/// its record planning each of `planned`, things made in its datasets
/// ([`atomos_pools_model::datasets::things`]), and its GUID kept.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn created(
    zfs: &Zfs,
    held: &mut Held,
    machine: &Machine,
    (pool, properties, planned): (&Pool, &[(String, String)], &[String]),
    told: &mut Told,
) -> Result<(), String> {
    let name = &pool.name;
    let mut noticed = Noticed::default();
    // The members waited for, said at the notice level as the wait begins
    // and again whenever they change: a start that takes its time says
    // what it waits for, and the disk to put in.
    let mut said_last: Vec<u32> = Vec::new();
    let until = Instant::now() + PATIENCE;
    let mut waiting = |missing: &[u32]| {
        if missing != said_last.as_slice() {
            told.say(
                Priority::Notice,
                &POOL_CREATE_WAITING,
                atomos_pools_model::waits_for(name, missing),
            );
            said_last = missing.to_vec();
        }
        match held.waited(&machine.places.dev, until) {
            Woken::Unwaited(why) => {
                Woken::Unwaited(format!("the pool {name} is not created: {why}"))
            }
            woken => woken,
        }
    };
    let creation = atomos_pools_model::creation(pool, machine, &mut waiting, &mut noticed);
    told.noticed(&noticed);
    let tree = match creation.map_err(|why| said(&why))? {
        Creation::Recorded(..) => return Ok(()),
        Creation::Stopped => {
            told.say(
                Priority::Info,
                &POOL_CREATE_STOPPED,
                format!(
                    "the pool {name} is not created yet: the unit was stopped while a member \
                     was waited for, nothing is written, and the next start creates it"
                ),
            );
            return Ok(());
        }
        Creation::Made(guid) => {
            told.say(
                Priority::Notice,
                &POOL_GUID_KEPT_LATE,
                format!(
                    "the pool {name}, {guid}, was created at a start that ended before its GUID \
                     was kept: it is kept now, as this machine's"
                ),
            );
            return Ok(());
        }
        Creation::Create(tree) => tree,
    };
    let ashift = atomos_pools_model::ashift(machine, &tree)
        .map_err(|why| said(&why))?
        .to_string();
    // Looked at once more, each member opened alone, right before libzfs is
    // handed it: `zpool_create()` looks at nothing a device holds.
    atomos_pools_model::readied(machine, &tree).map_err(atomos_pools_model::unreadied(name))?;
    told.say(
        Priority::Info,
        &POOL_CREATING,
        format!("creating the pool {name} on {}", tree.words().join(" ")),
    );
    let properties: Vec<(&str, &str)> = properties
        .iter()
        .map(|(property, value)| (property.as_str(), value.as_str()))
        .chain([(vdev::ASHIFT, ashift.as_str())])
        .collect();
    // Created with its record of the datasets it was given, its root made,
    // its headroom planned and each thing planned -- the device vault --,
    // in one property: a pool atomos made never lacks one, nor its plan
    // (atomos_pools_model::datasets; decision 0033 as amended 2026-12-27;
    // atomos_pools_model::datasets::things), and its import makes its
    // headroom.
    let record = planned
        .iter()
        .try_fold(Record::created(name), |record, key| {
            record.with_planned(name, key)
        })
        .ok_or_else(|| format!("the pool {name} is not created: {planned:?} plans no thing of it"))?
        .written();
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the pool this act creates, with its record of the datasets"
    )]
    zfs.create(name, &tree, &properties, &[(PROPERTY, record.as_str())])
        .map_err(|why| {
            format!(
                "the pool {name} is not created: nothing kept on it is mounted ({})",
                said(&why)
            )
        })?;
    // Committed -- `zpool_create()` returns once the pool's first sync is
    // on its disks -- so the members' markers go before the GUID is kept,
    // which the look at the pool made reads: a look that fails is a GUID
    // not read, and the pool let go as for every other cause.
    let guid = || zfs.state_of(name).map(|state| state.guid);
    if let Err(error) = atomos_pools_model::committed(machine, name, &tree, guid) {
        // The pool just created may be held a moment by zed, which looks
        // at it after its events: asked again, the first refusal said. Let
        // go by its name, opened anew, so that a look that failed leaves
        // nothing imported either.
        let mut asked = atomos_pools_model::AskedAgain::in_(told);
        let let_go = zfs.let_go(name, BUSY_WHOLE, asked.napping(napped));
        return Err(atomos_pools_model::uncommitted(name, &error, let_go));
    }
    if held.asked() {
        told.say(
            Priority::Info,
            &POOL_CREATED_AFTER_STOP,
            format!(
                "the pool {name} is created and its GUID kept: the stop asked while it was \
                 created waited for it"
            ),
        );
    }
    Ok(())
}

/// A stop held off, and the members waited for: SIGTERM, what systemd
/// sends a unit it stops, blocked and read off atomos-event-loop's one
/// source of signals, asked for where the act may end -- so that a stop
/// systemd waits for never cuts a clearing or a creation, and is said --
/// and, once a member is waited for, the kernel's device nodes watched and
/// the patience's deadline, each told in the same one wait. The process
/// ends after the act, the stop with it. A stop systemd 257 follows with
/// `SIGKILL` at once cuts it anywhere, as a power lost does, which the next
/// start finishes (roadmap M24.79).
pub(super) struct Held {
    /// The stop, and once a member is waited for the nodes' watch and the
    /// deadline, as sources of one loop.
    waits: EventLoop<Woke>,
    /// What they told.
    woke: Woke,
    /// Whether the nodes are watched yet, and the deadline set.
    watched: bool,
}

/// What the sources of a [`Held`] told.
#[derive(Debug, Default)]
struct Woke {
    /// A stop was asked: it stays asked.
    stopped: bool,
    /// A node was made or moved in, changes were lost, or the watch ended:
    /// the members are to be looked at again.
    came: bool,
    /// The patience's deadline passed.
    due: bool,
}

impl Held {
    /// A stop held off from now on, while the program runs its one thread,
    /// before the libraries are opened.
    ///
    /// # Errors
    ///
    /// Where it cannot be held off -- the kernel refuses the signalfd, the
    /// process having as many descriptors as it may, or the process runs a
    /// thread besides its one -- before anything is looked at.
    pub(super) fn off() -> Result<Self, String> {
        let unheld = |why: atomos_event_loop::Error| {
            format!(
                "the pool is not created: a stop could not be held off while it would be ({})",
                said(&why)
            )
        };
        let stops = Signals::new(&[Signal::TERM]).map_err(unheld)?;
        let held = Self::waiting().map_err(unheld)?;
        held.waits
            .handle()
            .insert_source(stops, |_, woke: &mut Woke| woke.stopped = true)
            .map_err(unheld)?;
        Ok(held)
    }

    /// Its loop, nothing in it yet.
    fn waiting() -> Result<Self, atomos_event_loop::Error> {
        Ok(Self {
            waits: EventLoop::new()?,
            woke: Woke::default(),
            watched: false,
        })
    }

    /// Whether a stop was asked while it was held off.
    fn asked(&mut self) -> bool {
        // What is there now, without waiting: a loop that cannot be
        // asked reads as no stop, as a signal descriptor that cannot be
        // read did.
        let _ = self
            .waits
            .dispatch(Some(std::time::Duration::ZERO), &mut self.woke);
        self.woke.stopped
    }

    /// Until a node is made in `dev`, the stop is asked, or `until`: what
    /// woke it, the stop first and the deadline before a node. The first
    /// wait lays the nodes' watch and the deadline, and asks for a look at
    /// once, waiting for nothing: what came before the watch was laid is
    /// what that look finds.
    fn waited(&mut self, dev: &Path, until: Instant) -> Woken {
        if !self.watched {
            return match self.watching(dev, until) {
                Ok(()) => Woken::Look,
                Err(why) => Woken::Unwaited(why),
            };
        }
        loop {
            if self.woke.stopped {
                return Woken::Stop;
            }
            if self.woke.due {
                return Woken::Due;
            }
            if std::mem::take(&mut self.woke.came) {
                return Woken::Look;
            }
            if let Err(why) = self.waits.dispatch(None, &mut self.woke) {
                return Woken::Unwaited(format!(
                    "the wait for its members failed ({})",
                    said(&why)
                ));
            }
        }
    }

    /// The nodes made in `dev` watched from now on, and the deadline
    /// `until` set.
    ///
    /// # Errors
    ///
    /// Why the nodes are not watched.
    fn watching(&mut self, dev: &Path, until: Instant) -> Result<(), String> {
        let unwatched = |why: atomos_event_loop::Error| {
            format!(
                "the disks that come in {} are not watched ({})",
                dev.display(),
                said(&why)
            )
        };
        let handle = self.waits.handle();
        // A name put in place says only that the members are to be looked
        // at again; a write or a removal says nothing of a disk put in. A
        // change lost, or the watch's end, has them looked at again too.
        handle
            .insert_source(
                FileWatch::directory(dev).map_err(unwatched)?,
                |change, woke: &mut Woke| {
                    if matches!(
                        change,
                        FileChange::Created(_)
                            | FileChange::Moved { .. }
                            | FileChange::Lost
                            | FileChange::Ended
                    ) {
                        woke.came = true;
                    }
                },
            )
            .map_err(unwatched)?;
        handle
            .insert_source(
                Timer::from_duration(until.saturating_duration_since(Instant::now())),
                |_, woke: &mut Woke| {
                    woke.due = true;
                    TimeoutAction::Drop
                },
            )
            .map_err(unwatched)?;
        self.watched = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use atomos_pools_model::Woken;
    use atomos_testkit::timeout::Timeout;

    use super::Held;

    /// Verifies: REQ-STORAGE-16. Technique: scenario -- a member's node
    /// made after the first look, before the watch is laid, and after the
    /// look that follows it. Oracle: the kernel itself (inotify(7)), and
    /// the deadline not reached.
    #[test]
    fn a_member_s_node_made_after_a_look_is_found_before_the_deadline() {
        for made_after in [1, 2] {
            let dev = atomos_testkit::shallow::directory("pools-dev").expect("a directory");
            let node = dev.path().join("vdb2");
            let mut held = Held::waiting().expect("a loop");
            // An answer's patience: long past what the kernel takes to
            // tell a node made, and short enough that a wait the node does
            // not end fails the test soon.
            let patience = Timeout::Answer.duration();
            let until = Instant::now() + patience;
            let mut looks = 0;
            let found = loop {
                looks += 1;
                if node.exists() {
                    break true;
                }
                if looks == made_after {
                    std::fs::write(&node, b"").expect("made");
                }
                match held.waited(dev.path(), until) {
                    Woken::Look => {}
                    Woken::Due => break false,
                    woken => panic!("{woken:?}"),
                }
            };
            assert!(
                found,
                "made after look {made_after}: not found by {patience:?}"
            );
            assert!(Instant::now() < until, "made after look {made_after}");
            assert_eq!(looks, made_after + 1, "made after look {made_after}");
        }
    }

    /// Verifies: REQ-STORAGE-16. Technique: boundary -- nothing made until
    /// the deadline, which is past at once. Oracle: specification.
    #[test]
    fn a_wait_nothing_ends_ends_at_its_deadline() {
        let dev = atomos_testkit::shallow::directory("pools-dev").expect("a directory");
        let mut held = Held::waiting().expect("a loop");
        let until = Instant::now();
        assert_eq!(held.waited(dev.path(), until), Woken::Look);
        assert_eq!(held.waited(dev.path(), until), Woken::Due);
        assert!(!held.asked());
        // A directory that is not there is not watched, and said so.
        let mut unwatched = Held::waiting().expect("a loop");
        let gone = dev.path().join("gone");
        match unwatched.waited(&gone, until) {
            Woken::Unwaited(why) => assert!(
                why.starts_with(&format!(
                    "the disks that come in {} are not watched",
                    gone.display()
                )),
                "{why}"
            ),
            woken => panic!("{woken:?}"),
        }
    }
}
