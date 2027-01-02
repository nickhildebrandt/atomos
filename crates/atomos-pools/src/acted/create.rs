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
//! Nothing of the pool is mounted; the pool carries its mark
//! ([`atomos_pools_model::datasets::BEGUN`]) from the transaction that
//! creates it on, and its root dataset the record of the datasets it was
//! given once its creation has ended, its root alone
//! ([`atomos_pools_model::datasets`]); its other properties are the
//! import's to set, at every start, before any dataset of it is made.
//!
//! A start cut short at any change is finished by the next: labels a
//! creation wrote and never committed are cleared and the pool created
//! again, a pool committed whose GUID was not kept is this machine's
//! (`made`) -- imported, its root given its record where that start cut
//! the creation before it
//! ([`atomos_pools_model::datasets::finished`]), and its GUID kept
//! then: a kill at any instant is such a cut, and so finished
//! (`a_creation_killed_between_any_two_of_its_steps_is_finished_by_the_next_start`;
//! on a real disk under OpenZFS, the creation's process killed after each
//! of its acts,
//! `a_creation_on_a_real_disk_killed_between_any_two_acts_is_finished_by_the_next_start`).
//! A stop is held off where systemd waits for it. The program is the first
//! process of a PID namespace of its own (`PrivatePIDs=yes`), which takes
//! no `SIGTERM` it does not ask for, so the act holds it off from its start
//! and asks for it itself: while a member is waited for -- which member it
//! is said at the notice level as the wait begins, and whenever that
//! changes -- once a round, the act then ending with nothing written, said
//! at the journal's info level;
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

use std::time::Instant;

use atomos_error::said;
use atomos_event_loop::Signals;
use atomos_journal::Priority;
use atomos_journal::message::pools::{
    POOL_CREATE_STOPPED, POOL_CREATE_WAITING, POOL_CREATED_AFTER_STOP, POOL_CREATING,
    POOL_GUID_KEPT_LATE,
};
use atomos_pools_model::acts::Told;
use atomos_pools_model::datasets::{BEGUN, PROPERTY, Record};
use atomos_pools_model::{Creation, Machine, Noticed, PATIENCE, Pool};
use atomos_syscall_process::process::Signal;
use atomos_zfs::Zfs;
use atomos_zfs::pool::{BUSY_WHOLE, napped};
use atomos_zfs_model::{compatibility, vdev};

/// The properties the creating act sets itself of the pool laid out as
/// `tree` on `machine`, never a unit's word: its block shift of its
/// members' disks ([`atomos_pools_model::ashift`]), its trimming by their
/// kind ([`atomos_pools_model::autotrim`]) and its feature set, the two
/// slots' older ([`compatibility::created`]; the image's own, as the act
/// knows no other slot's image).
///
/// # Errors
///
/// A member's disk whose block cannot be read, said.
fn own_properties(
    machine: &Machine,
    tree: &vdev::Tree,
) -> Result<[(&'static str, String); 3], String> {
    let ashift = atomos_pools_model::ashift(machine, tree).map_err(|why| said(&why))?;
    let autotrim = if atomos_pools_model::autotrim(machine, tree) {
        "on"
    } else {
        "off"
    };
    Ok([
        (vdev::ASHIFT, ashift.to_string()),
        (atomos_pools_model::AUTOTRIM, autotrim.to_owned()),
        (compatibility::PROPERTY, compatibility::created(None).name()),
    ])
}

/// The pool `pool` created where the machine did not create it before,
/// each of `properties` -- a name and its value -- one of the pool's own,
/// its block shift its members' disks' ([`atomos_pools_model::ashift`]),
/// trimming as it frees where they are of a kind that gains by it
/// ([`atomos_pools_model::autotrim`]), its feature set the two slots'
/// older one ([`compatibility::created`]: the image's own, as no other
/// slot's image is known to the act -- its creation at the machine's first
/// start, or for a pool the image is the first to declare),
/// its record planning each of `planned`, things made in its datasets
/// ([`atomos_pools_model::datasets::things`]), and its GUID kept.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn created(
    zfs: &Zfs,
    held: &Held,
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
    let mut waiting = |missing: &[u32]| {
        if missing != said_last.as_slice() {
            told.say(
                Priority::Notice,
                &POOL_CREATE_WAITING,
                atomos_pools_model::waits_for(name, missing),
            );
            said_last = missing.to_vec();
        }
        held.asked()
    };
    let creation = atomos_pools_model::creation(
        pool,
        machine,
        (Instant::now() + PATIENCE, &mut waiting),
        &mut noticed,
    );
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
            return kept_late(zfs, machine, (name, pool.external), guid, told);
        }
        Creation::Create(tree) => tree,
    };
    let own = own_properties(machine, &tree)?;
    // Looked at once more, each member opened alone, right before libzfs is
    // handed it: `zpool_create()` looks at nothing a device holds.
    atomos_pools_model::readied(machine, &tree).map_err(atomos_pools_model::unreadied(name))?;
    told.say(
        Priority::Info,
        &POOL_CREATING,
        format!("creating the pool {name} on {}", tree.words().join(" ")),
    );
    // Created with its record of the datasets it was given, its root made,
    // its headroom planned and each thing planned -- the device vault --
    // (atomos_pools_model::datasets; decision 0033 as amended 2026-12-27;
    // atomos_pools_model::datasets::things), and its import makes its
    // headroom. The record is its root's, which OpenZFS writes in a
    // transaction after the one that creates the pool, so a cut between
    // the two leaves the pool without it; the same record is the pool's
    // mark, one of the pool's own properties, which OpenZFS writes in the
    // creating transaction itself: a pool atomos began never lacks its
    // mark, and the next start finishes a creation cut before its record
    // (atomos_pools_model::datasets::finished).
    let record = Record::created(name, planned)
        .ok_or_else(|| format!("the pool {name} is not created: {planned:?} plans no thing of it"))?
        .written();
    let properties: Vec<(&str, &str)> = properties
        .iter()
        .map(|(property, value)| (property.as_str(), value.as_str()))
        .chain(
            own.iter()
                .map(|(property, value)| (*property, value.as_str())),
        )
        .chain([(BEGUN, record.as_str())])
        .collect();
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

/// The pool `name` of the GUID `guid`, `external` whether its members may
/// be on a disk anybody can take out, that the creation found made at a
/// start that ended before its GUID was kept ([`Creation::Made`]): imported,
/// its creation finished where that start cut it, and its GUID kept then.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
fn kept_late(
    zfs: &Zfs,
    machine: &Machine,
    (name, external): (&str, bool),
    guid: u64,
    told: &mut Told,
) -> Result<(), String> {
    // Imported here -- taken as it is where the start cut short left it
    // imported -- as a creation leaves the pool it creates, the import
    // finding it imported, so that a creation that start cut before its
    // root's record is finished: every such cut lies before the GUID is
    // kept, as `zpool_create()` answers once the root's properties are on
    // the disks, so here alone, never at a start that found the GUID kept
    // (D-20270101-1950; atomos_pools_model::datasets::finished). The
    // GUID is kept only then, so that a start cut or failed while it
    // imports or finishes is found so again by the next. Its disks were
    // just read; the import's own wait, bounded by its patience, holds a
    // stop off no longer than it.
    super::import::held(zfs, machine, (name, external), guid, told)?;
    if told.failed() {
        return Ok(());
    }
    super::datasets::finished(zfs, name, told);
    if told.failed() {
        return Ok(());
    }
    atomos_pools_model::kept(machine, name, guid).map_err(|why| said(&why))?;
    told.say(
        Priority::Notice,
        &POOL_GUID_KEPT_LATE,
        format!(
            "the pool {name}, {guid}, was created at a start that ended before its GUID \
             was kept: it is kept now, as this machine's"
        ),
    );
    Ok(())
}

/// A stop held off: SIGTERM, what systemd sends a unit it stops, blocked
/// and read off atomos-event-loop's one source of signals, asked for where
/// the act may end -- so that a stop systemd waits for never cuts a
/// clearing or a creation, and is said. The process ends after the act,
/// the stop with it. A stop systemd 257 follows with `SIGKILL` at once cuts
/// it anywhere, as a power lost does, which the next start finishes
/// (roadmap M24.79).
pub(super) struct Held {
    /// Where a stop asked meanwhile is read.
    stops: Signals,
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
        let stops = Signals::new(&[Signal::TERM]).map_err(|why| {
            format!(
                "the pool is not created: a stop could not be held off while it would be ({})",
                said(&why)
            )
        })?;
        Ok(Self { stops })
    }

    /// Whether a stop was asked while it was held off.
    fn asked(&self) -> bool {
        matches!(self.stops.pending(), Ok(Some(_)))
    }
}
