// SPDX-License-Identifier: Apache-2.0

//! The acts a pool's units ask for ([`atomos_pools_model::acts`]), done through
//! ZFS's own libraries (`atomos-zfs`): the program's own, so that nothing
//! that links the library links ZFS. Every call here is one of the
//! libraries' and runs on a machine with ZFS alone: what it decides is the
//! library's, tested there; these lines are proved by the QEMU tests of the
//! pools, which run the program on machines with real pools, measured by
//! ci/coverage-machines.tsv.

mod create;
mod datasets;
mod import;
mod keys;
mod upkeep;
mod vault;

use atomos_pools_model::Machine;
use atomos_pools_model::acts::{Act, Told};
use atomos_zfs::Zfs;

/// `act` done on `machine`, through ZFS's libraries, opened here, saying
/// each line to `told` as it goes; whether it failed. The creation holds a stop off before the
/// libraries are opened ([`create::Held`]): the program is the first process
/// of a PID namespace of its own, which takes no `SIGTERM` it has not asked
/// for, so a stop at any moment of the act is one it asks for itself --
/// where systemd waits for it, which 257 does not always do (roadmap
/// M24.79): its `SIGKILL` then cuts the act as a power lost does.
pub(crate) fn acted(act: &Act, machine: &Machine, mut told: Told) -> Told {
    let opened = || Zfs::open().map_err(|error| atomos_error::said(&error));
    let done = match act {
        Act::Create {
            pool,
            properties,
            planned,
        } => create::Held::off().and_then(|held| {
            let creating = (pool, properties.as_slice(), planned.as_slice());
            opened().and_then(|zfs| create::created(&zfs, &held, machine, creating, &mut told))
        }),
        Act::Import {
            pool,
            external,
            root,
            plain,
        } => opened().and_then(|zfs| {
            import::imported(&zfs, machine, (pool, *external), (root, plain), &mut told)
        }),
        Act::Reserve {
            pool,
            journal,
            room,
        } => opened().and_then(|zfs| upkeep::reserved(&zfs, (pool, *journal), room, &mut told)),
        Act::Key {
            pool,
            encryption,
            datasets,
            restored,
        } => opened().and_then(|zfs| {
            let keyed = (pool.as_str(), *encryption, *restored);
            keys::loaded(&zfs, keyed, datasets, &mut told)
        }),
        Act::Scrub(pool) => opened().and_then(|zfs| upkeep::scrubbed(&zfs, pool, &mut told)),
        Act::Trim(pool) => opened().and_then(|zfs| upkeep::trimmed(&zfs, pool, &mut told)),
        Act::Health(pool) => opened().and_then(|zfs| upkeep::checked(&zfs, pool, &mut told)),
        Act::Room { pool, full } => {
            opened().and_then(|zfs| upkeep::watched(&zfs, (pool, *full), &mut told))
        }
        Act::Vault { pool, dataset } => {
            opened().map(|zfs| vault::told(&zfs, (pool, dataset), &mut told))
        }
        // Read from the facts the acts left: no ZFS, and no root.
        Act::Lost(pool) => {
            datasets::lost(pool, &mut told);
            Ok(())
        }
    };
    if let Err(why) = done {
        told.act_failed(why);
    }
    told
}
