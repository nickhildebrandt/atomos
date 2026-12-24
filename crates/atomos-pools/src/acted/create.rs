// SPDX-License-Identifier: Apache-2.0

//! A pool created at the machine's first start (Q-370), before its import,
//! on the members [`atomos_pools_model::creation`] decides -- nothing where
//! its GUID is kept, whether or not its disks are there: a pool whose GUID
//! is kept is never created again -- with the pool's properties the unit
//! gives, laid out as [`atomos_pools_model::layout`] lays it out, and its
//! GUID kept on the ESP before it is imported ([`atomos_pools_model::kept`]).
//! Never forced: a member that holds anything but this machine's own pool
//! is never written over, and [`atomos_pools_model::creation`] refuses it.
//! Nothing of the pool is mounted; its root dataset's properties are the
//! import's to set, at every start, before any dataset of it is made.
//!
//! A start cut short at any change is finished by the next: labels a
//! creation wrote and never committed are cleared and the pool created
//! again, and a pool committed whose GUID was not kept is this machine's
//! (`made`) and kept then. A stop is no cut. The program is the first
//! process of a PID namespace of its own (`PrivatePIDs=yes`), which takes
//! no `SIGTERM` it does not ask for, so the act holds it off from its start
//! and asks for it itself: while a member is waited for, once a round, the
//! act then ending with nothing written, said at the journal's info level;
//! and once the pool is created and its GUID kept, said there too -- never
//! between, while labels are cleared or the pool is created. A stop thus
//! waits a fraction of a second, bounded by systemd's stop timeout of the
//! unit, its default of 90 seconds, after which systemd kills it and fails
//! the unit at the error level: a creation that hangs, on a dying disk, is
//! said as an error, as every creation that fails is.

use std::os::fd::OwnedFd;
use std::time::Instant;

use atomos_error::said;
use atomos_journal::Priority;
use atomos_pools_model::acts::Told;
use atomos_pools_model::{Creation, Machine, Noticed, PATIENCE, Pool};
use atomos_syscall::signal::{self, Masking, SignalSet, SignalfdFlags};
use atomos_syscall_process::process::Signal;
use atomos_zfs::Zfs;

/// The pool `pool` created where the machine did not create it before,
/// each of `properties` -- a name and its value -- one of the pool's own,
/// and its GUID kept.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn created(
    zfs: &Zfs,
    held: &Held,
    machine: &Machine,
    (pool, properties): (&Pool, &[(String, String)]),
    told: &mut Told,
) -> Result<(), String> {
    let name = &pool.name;
    let mut noticed = Noticed::default();
    let mut stopped = || held.asked();
    let creation = atomos_pools_model::creation(
        pool,
        machine,
        (Instant::now() + PATIENCE, &mut stopped),
        &mut noticed,
    );
    told.noticed(&noticed);
    let tree = match creation.map_err(|why| said(&why))? {
        Creation::Recorded(..) => return Ok(()),
        Creation::Stopped => {
            told.say(
                Priority::Info,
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
                format!(
                    "the pool {name}, {guid}, was created at a start that ended before its GUID \
                     was kept: it is kept now, as this machine's"
                ),
            );
            return Ok(());
        }
        Creation::Create(tree) => tree,
    };
    told.say(
        Priority::Info,
        format!("creating the pool {name} on {}", tree.words().join(" ")),
    );
    let properties: Vec<(&str, &str)> = properties
        .iter()
        .map(|(property, value)| (property.as_str(), value.as_str()))
        .collect();
    zfs.create(name, &tree, &properties, &[]).map_err(|why| {
        format!(
            "the pool {name} is not created: nothing kept on it is mounted ({})",
            said(&why)
        )
    })?;
    let made = zfs.pool(name).map_err(|why| said(&why))?;
    // Committed -- `zpool_create()` returns once the pool's first sync is
    // on its disks -- so the members' markers go before the GUID is kept.
    let kept = atomos_pools_model::unmarked(machine, &tree)
        .map_err(|why| said(&why))
        .and_then(|()| made.state().map_err(|why| said(&why)))
        .and_then(|state| {
            atomos_pools_model::kept(machine, name, state.guid).map_err(|why| said(&why))
        });
    if let Err(why) = kept {
        return Err(match made.export() {
            Ok(()) => format!(
                "the pool {name} is created, and let go: its GUID is not kept, which the next \
                 start keeps ({why})"
            ),
            Err(error) => format!(
                "the pool {name} is created, and its GUID is not kept, which the next start \
                 keeps ({why}); it could not be let go ({})",
                said(&error)
            ),
        });
    }
    if held.asked() {
        told.say(
            Priority::Info,
            format!(
                "the pool {name} is created and its GUID kept: the stop asked while it was \
                 created waited for it"
            ),
        );
    }
    Ok(())
}

/// A stop held off: SIGTERM, what systemd sends a unit it stops, blocked
/// and read off a signalfd of its own, asked for where the act may end --
/// so that a stop never cuts a clearing or a creation, and is said. The
/// process ends after the act, the stop with it.
pub(super) struct Held {
    /// Where a stop asked meanwhile is read.
    stops: OwnedFd,
}

impl Held {
    /// A stop held off from now on.
    ///
    /// # Errors
    ///
    /// Where the kernel refuses the signalfd -- the process has as many
    /// descriptors as it may -- before anything is looked at.
    pub(super) fn off() -> Result<Self, String> {
        let refused = |why: atomos_syscall_process::Errno| {
            format!(
                "the pool is not created: a stop could not be held off while it would be ({})",
                said(&why)
            )
        };
        let set = SignalSet::empty().with(Signal::TERM).map_err(refused)?;
        signal::pthread_sigmask(Masking::Block, set).map_err(refused)?;
        let stops = signal::signalfd(set, SignalfdFlags::NONBLOCK | SignalfdFlags::CLOEXEC)
            .map_err(refused)?;
        Ok(Self { stops })
    }

    /// Whether a stop was asked while it was held off.
    fn asked(&self) -> bool {
        signal::signalfd_read(&self.stops).is_ok()
    }
}
