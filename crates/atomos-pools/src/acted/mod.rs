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
mod founding;
mod import;
mod keys;
mod upkeep;
mod vault;

use std::path::Path;

use atomos_pools_model::Machine;
use atomos_pools_model::acts::{Act, Declaration, Told, linked};
use atomos_pools_model::datasets::proven::Declared;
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
        } => create::Held::off().and_then(|mut held| {
            let creating = (pool, properties.as_slice(), planned.as_slice());
            opened().and_then(|zfs| create::created(&zfs, &mut held, machine, creating, &mut told))
        }),
        Act::Import {
            pool,
            external,
            headroom,
            root,
            plain,
            apart,
            things,
            encrypted,
        } => opened().and_then(|zfs| {
            let imported = (pool.as_str(), *external, *headroom);
            let given = (
                root.as_slice(),
                (plain.as_slice(), apart.as_slice()),
                things.as_slice(),
            );
            import::imported(&zfs, machine, imported, given, &mut told)?;
            held(&zfs, pool, encrypted.as_ref(), &mut told)
        }),
        Act::Reserve {
            pool,
            journals,
            recorded,
            room,
        } => reserved((pool, *journals, *recorded), room, &mut told),
        Act::Reserved {
            pool,
            journals,
            room,
        } => opened().and_then(|zfs| upkeep::kept(&zfs, (pool, *journals), room, &mut told)),
        Act::Properties {
            pool,
            failmode,
            headroom,
            root,
        } => opened().and_then(|zfs| {
            let asked = (pool.as_str(), failmode.as_str(), *headroom);
            upkeep::properties(&zfs, machine, asked, root, &mut told)
        }),
        Act::Shared { pool, datasets } => {
            opened().and_then(|zfs| upkeep::shared(&zfs, pool, datasets, &mut told))
        }
        Act::Key {
            pool,
            encryption,
            datasets,
            restored,
            things,
            containers,
        } => opened().and_then(|zfs| {
            let keyed = (pool.as_str(), *encryption, *restored);
            keys::loaded(&zfs, keyed, (datasets, things, containers), &mut told)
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
        Act::Founding {
            pool,
            dataset,
            member,
        } => founding::handed().and_then(|listening| {
            opened().and_then(|zfs| {
                founding::answered(
                    &zfs,
                    (pool, dataset),
                    Path::new(member),
                    &listening,
                    &mut told,
                )
            })
        }),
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

/// Each dataset of `pool` held unless its key is proven, where `encrypted`
/// declares the pool encrypted -- nothing where the import before it
/// failed, as `told` says.
fn held(
    zfs: &Zfs,
    pool: &str,
    encrypted: Option<&Declaration>,
    told: &mut Told,
) -> Result<(), String> {
    if told.failed() {
        return Ok(());
    }
    encrypted.map_or(Ok(()), |declaration| {
        let declared = Declared {
            pool,
            encryption: declaration.encryption,
            named: &declaration.named,
            containers: &declaration.containers,
        };
        datasets::held_unless_proven(zfs, &declared, told).map(drop)
    })
}

/// The reserve act on `pool`: the record's place first, which asks nothing
/// of ZFS -- laid before the record's journald opens it, whatever the room
/// -- then each dataset's `room`, and where the image raises detail
/// (`recorded`) the record's dataset bounded by its room as well: its
/// quota.
fn reserved(
    (pool, journals, recorded): (&str, u64, bool),
    room: &[(String, atomos_pools_model::acts::upkeep::Room)],
    told: &mut Told,
) -> Result<(), String> {
    told.heard_from(linked::laid(
        Path::new(linked::JOURNALS),
        Path::new(linked::MACHINE_ID),
        recorded.then(|| Path::new(linked::LINKED_TO)),
    ));
    let record = format!("{pool}/{}", linked::NAMESPACE);
    let bounded = recorded.then_some(record.as_str());
    let zfs = Zfs::open().map_err(|error| atomos_error::said(&error))?;
    upkeep::reserved(&zfs, (pool, journals), (room, bounded), told)
}
