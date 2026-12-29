// SPDX-License-Identifier: Apache-2.0

//! Follows `zfs`: `lib/libzfs/libzfs_pool.c`, `cmd/zpool/zpool_main.c`,
//! `include/sys/fs/zfs.h`; read and written anew, no line translated: the
//! state read once from the configuration, never from `zpool status`.
//!
//! A pool's state, read once from the configuration libzfs answers for it
//! (`zpool_get_config()` of `<libzfs.h>`, OpenZFS 2.4.5): its health and
//! each device's, the errors each device met, the scan that runs or ran
//! last -- a scrub, a resilver -- and the errors that lost data for good.
//! It is the one reading of a pool's state (archreview-r21 S-10): what
//! says a pool's health, what trims the disks ZFS can write to and what
//! shows it to a person all read this, never a text of `zpool status`.
//! Beside it, how full the pool's datasets may get ([`Room`]), and whether
//! a pool found on its devices is another host's ([`claim`]).

use crate::nvlist::NvList;
use crate::vdev::{CHILDREN, PATH, TYPE};

/// `ZPOOL_CONFIG_POOL_NAME`, `<sys/fs/zfs.h>`.
pub const POOL_NAME: &str = "name";

/// `ZPOOL_CONFIG_POOL_GUID`.
pub const POOL_GUID: &str = "pool_guid";

/// `ZPOOL_CONFIG_VDEV_TREE`.
pub const VDEV_TREE: &str = "vdev_tree";

/// `ZPOOL_CONFIG_VDEV_STATS`: a vdev's `vdev_stat_t`, as an array of
/// `uint64`.
pub const VDEV_STATS: &str = "vdev_stats";

/// `ZPOOL_CONFIG_SCAN_STATS`: the pool's `pool_scan_stat_t`, as an array
/// of `uint64`, on its root vdev.
pub const SCAN_STATS: &str = "scan_stats";

/// `ZPOOL_CONFIG_ERRCOUNT`: how many blocks lost data for good.
pub const ERRCOUNT: &str = "error_count";

/// `ZPOOL_CONFIG_POOL_STATE`: a pool's `pool_state_t`, as its labels say.
pub const POOL_STATE: &str = "state";

/// `ZPOOL_CONFIG_HOSTID`: the host ID of the host that imported it last.
pub const HOSTID: &str = "hostid";

/// `ZPOOL_CONFIG_LOAD_INFO`: what the kernel's look at a pool found
/// (`spa_tryimport()`) learnt of it.
pub const LOAD_INFO: &str = "load_info";

/// `ZPOOL_CONFIG_MMP_STATE`: the pool's multihost protection's
/// `mmp_state_t`, where it has it on.
pub const MMP_STATE: &str = "mmp_state";

/// `POOL_STATE_EXPORTED`, `pool_state_t`.
const EXPORTED: u64 = 1;

/// `MMP_STATE_ACTIVE`, `mmp_state_t`: another host has the pool imported.
const MMP_ACTIVE: u64 = 0;

/// `MMP_STATE_INACTIVE`: no host has it imported.
const MMP_INACTIVE: u64 = 1;

/// `MMP_STATE_NO_HOSTID`: this host has no host ID, without which the
/// protection cannot tell.
const MMP_NO_HOSTID: u64 = 2;

/// The index in `vdev_stat_t` of `vs_state`, `vs_aux`, `vs_read_errors`,
/// `vs_write_errors` and `vs_checksum_errors` -- after `vs_ops` and `vs_bytes`, six each
/// (`VS_ZIO_TYPES`).
const STAT: Stat = Stat {
    state: 1,
    aux: 2,
    read_errors: 20,
    write_errors: 21,
    checksum_errors: 22,
};

/// Where in `vdev_stat_t` each number this reading takes is.
struct Stat {
    /// `vs_state`.
    state: usize,
    /// `vs_aux`.
    aux: usize,
    /// `vs_read_errors`.
    read_errors: usize,
    /// `vs_write_errors`.
    write_errors: usize,
    /// `vs_checksum_errors`.
    checksum_errors: usize,
}

/// A pool's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolState {
    /// Its name.
    pub name: String,
    /// Its GUID.
    pub guid: u64,
    /// Its root vdev: the pool's health, and every device beneath it.
    pub root: Device,
    /// The scan that runs, or that ran last.
    pub scan: Scan,
    /// How many blocks lost data for good: what a scrub or a read found no
    /// good copy of (`zpool status -v`'s permanent errors).
    pub permanent_errors: u64,
}

/// A vdev of the pool, and those beneath it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Its type: `root`, `mirror`, `disk`, ...
    pub kind: String,
    /// Its path, for a leaf.
    pub path: Option<String>,
    /// Its health.
    pub health: Health,
    /// The errors it met since the pool was imported or they were cleared.
    pub errors: Errors,
    /// The vdevs beneath it.
    pub children: Vec<Device>,
}

/// The errors a device met.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Errors {
    /// Reads that failed.
    pub read: u64,
    /// Writes that failed.
    pub write: u64,
    /// Blocks read whose checksum did not hold.
    pub checksum: u64,
}

/// The room a pool's datasets may fill, as ZFS counts it of its root
/// dataset: `used`, each reservation within it counted whole, and
/// `available` beside it -- ZFS's own reserve (its slop space) left out.
/// Not the share of the pool's blocks that are written (`zpool list`'s
/// `capacity`): a pool nothing more can be written to still has that
/// reserve and every reservation not yet written to unwritten, on a pool
/// of a few gibibytes more than a tenth of it (a mirror of two disks
/// filled on a running machine, 2026-12-22).
///
/// The one reckoning of a pool's room: what its datasets may fill beside
/// the headroom (Q-509; [`Room::beside`]), how full they are of it
/// ([`Room::percent`], the room watch's) and a share of it
/// ([`Room::shared`], a backup hub's for each machine it pulls).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    /// The root dataset's `used`, in bytes.
    pub used: u64,
    /// Its `available`, in bytes.
    pub available: u64,
}

impl Room {
    /// How much of the room is taken, in whole per cent rounded down; none
    /// for a pool of no room, which ZFS never says of one imported.
    #[must_use]
    pub fn percent(self) -> Option<u64> {
        let whole = u128::from(self.used) + u128::from(self.available);
        (whole > 0).then(|| u64::try_from(u128::from(self.used) * 100 / whole).unwrap_or(u64::MAX))
    }

    /// The room the pool's datasets may fill, the headroom (Q-509) kept
    /// free of every one of them: `headroom` the bytes its dataset holds
    /// back, its own `used` -- its `refreservation`, which the root's
    /// `used` counts whole and its `available` already lacks. Nought for a
    /// pool whose headroom is gone, whose datasets may fill all of it.
    #[must_use]
    pub fn beside(self, headroom: u64) -> Self {
        Self {
            used: self.used.saturating_sub(headroom),
            available: self.available,
        }
    }

    /// All of it, `used` and `available`, in bytes.
    #[must_use]
    pub fn whole(self) -> u64 {
        self.used.saturating_add(self.available)
    }

    /// One of `parts` even shares of [`SHARED`] of all of it, in bytes, a
    /// share for nought parts all of [`SHARED`]: the room a backup hub
    /// bounds each machine it pulls to (Q-454, roadmap M10.24), so that a
    /// machine that sends without end fills its own share and nobody
    /// else's, and the hub's own datasets keep the rest -- taken of what is
    /// left beside the headroom ([`Room::beside`]), which no dataset is
    /// given (Q-509).
    #[must_use]
    pub fn shared(self, parts: u64) -> u64 {
        let (numerator, denominator) = SHARED;
        let shared = u128::from(self.whole()) * u128::from(numerator)
            / u128::from(denominator)
            / u128::from(parts.max(1));
        u64::try_from(shared).unwrap_or(u64::MAX)
    }
}

/// The part of a backup hub's room its machines' shares divide between
/// them, as a fraction: nine tenths ([`Room::shared`]; roadmap M10.24).
pub const SHARED: (u64, u64) = (9, 10);

/// A vdev's health, as `zpool_state_to_name()` (`libzfs_pool.c`) names
/// each `vdev_state_t` and `vdev_aux_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Health {
    /// `VDEV_STATE_HEALTHY`: every copy is there.
    Online,
    /// `VDEV_STATE_DEGRADED`: a copy is missing, but the data is whole.
    Degraded,
    /// `VDEV_STATE_FAULTED`, or one that cannot be opened for its data or
    /// its log: faulted by ZFS.
    Faulted,
    /// `VDEV_STATE_OFFLINE` or `VDEV_STATE_CLOSED`.
    Offline,
    /// `VDEV_STATE_REMOVED`: the device was taken away.
    Removed,
    /// `VDEV_STATE_CANT_OPEN` for a pool split off.
    Split,
    /// `VDEV_STATE_CANT_OPEN`: the device cannot be opened.
    Unavailable,
    /// `VDEV_STATE_UNKNOWN`, or a number `vdev_state_t` does not have.
    Unknown,
}

/// `vdev_state_t`'s numbers, `<sys/fs/zfs.h>`.
const CLOSED: u64 = 1;
/// `VDEV_STATE_OFFLINE`.
const OFFLINE: u64 = 2;
/// `VDEV_STATE_REMOVED`.
const REMOVED: u64 = 3;
/// `VDEV_STATE_CANT_OPEN`.
const CANT_OPEN: u64 = 4;
/// `VDEV_STATE_FAULTED`.
const FAULTED: u64 = 5;
/// `VDEV_STATE_DEGRADED`.
const DEGRADED: u64 = 6;
/// `VDEV_STATE_HEALTHY`.
const HEALTHY: u64 = 7;
/// `VDEV_AUX_CORRUPT_DATA`, `vdev_aux_t`.
const AUX_CORRUPT_DATA: u64 = 2;
/// `VDEV_AUX_BAD_LOG`.
const AUX_BAD_LOG: u64 = 13;
/// `VDEV_AUX_SPLIT_POOL`.
const AUX_SPLIT_POOL: u64 = 15;

impl Health {
    /// The health of a vdev of the state `state` and the reason `aux`.
    #[must_use]
    pub fn of(state: u64, aux: u64) -> Self {
        match (state, aux) {
            (CLOSED | OFFLINE, _) => Self::Offline,
            (REMOVED, _) => Self::Removed,
            (CANT_OPEN, AUX_CORRUPT_DATA | AUX_BAD_LOG) | (FAULTED, _) => Self::Faulted,
            (CANT_OPEN, AUX_SPLIT_POOL) => Self::Split,
            (CANT_OPEN, _) => Self::Unavailable,
            (DEGRADED, _) => Self::Degraded,
            (HEALTHY, _) => Self::Online,
            _ => Self::Unknown,
        }
    }

    /// Whether ZFS can write to a device of this health: online, or
    /// degraded -- a device that met too many errors, still written to.
    #[must_use]
    pub fn writable(self) -> bool {
        matches!(self, Self::Online | Self::Degraded)
    }

    /// The word `zpool status` says it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Online => "ONLINE",
            Self::Degraded => "DEGRADED",
            Self::Faulted => "FAULTED",
            Self::Offline => "OFFLINE",
            Self::Removed => "REMOVED",
            Self::Split => "SPLIT",
            Self::Unavailable => "UNAVAIL",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// The scan that runs on a pool, or that ran last (`pool_scan_stat_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scan {
    /// None ever ran.
    None,
    /// One runs: what it scans, and how many of the bytes it is to examine
    /// it examined.
    Running {
        /// A scrub or a resilver.
        what: Scanned,
        /// Bytes examined.
        examined: u64,
        /// Bytes to examine.
        to_examine: u64,
    },
    /// The last ended: what it scanned, and how many errors it met.
    Finished {
        /// A scrub or a resilver.
        what: Scanned,
        /// The errors it met.
        errors: u64,
    },
    /// The last was cancelled.
    Cancelled {
        /// A scrub or a resilver.
        what: Scanned,
    },
}

/// What a scan does (`pool_scan_func_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scanned {
    /// `POOL_SCAN_SCRUB`: every block read and checked.
    Scrub,
    /// `POOL_SCAN_RESILVER`: a device's copies made again.
    Resilver,
    /// `POOL_SCAN_ERRORSCRUB`: the blocks of the error log read again.
    ErrorScrub,
}

/// Why a configuration is not a pool's this reading understands.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Incomplete {
    /// A value the reading needs is not in it, or not of its type.
    #[error("the pool's configuration holds no {0} of the type libzfs gives it")]
    Missing(&'static str),
    /// A vdev's stats are shorter than `vdev_stat_t`'s fields read.
    #[error("a vdev's stats hold {0} numbers, fewer than vdev_stat_t's that are read")]
    Stats(usize),
    /// The scan's stats are shorter than `pool_scan_stat_t`'s first nine.
    #[error("the pool's scan stats hold {0} numbers, fewer than pool_scan_stat_t's nine on disk")]
    ScanStats(usize),
}

/// The state of the pool whose configuration `config` is, as
/// `zpool_get_config()` answers it.
///
/// # Errors
///
/// [`Incomplete`], where the configuration lacks what a pool's holds.
pub fn read(config: &NvList) -> Result<PoolState, Incomplete> {
    let name = config
        .string(POOL_NAME)
        .ok_or(Incomplete::Missing(POOL_NAME))?;
    let guid = config
        .uint64(POOL_GUID)
        .ok_or(Incomplete::Missing(POOL_GUID))?;
    let tree = config
        .nvlist(VDEV_TREE)
        .ok_or(Incomplete::Missing(VDEV_TREE))?;
    let root = device(tree, 0)?;
    let scan = match tree.uint64s(SCAN_STATS) {
        None => Scan::None,
        Some(stats) => scan(stats)?,
    };
    Ok(PoolState {
        name: name.to_owned(),
        guid,
        root,
        scan,
        permanent_errors: config.uint64(ERRCOUNT).unwrap_or(0),
    })
}

/// How deep vdevs nest at most: a root, a mirror or raidz, a spare or a
/// replacing vdev, a leaf -- with room.
const DEEPEST: usize = 8;

/// The vdev `tree` describes, `depth` beneath the root.
fn device(tree: &NvList, depth: usize) -> Result<Device, Incomplete> {
    let kind = tree.string(TYPE).ok_or(Incomplete::Missing(TYPE))?;
    let stats = tree
        .uint64s(VDEV_STATS)
        .ok_or(Incomplete::Missing(VDEV_STATS))?;
    if stats.len() <= STAT.checksum_errors {
        return Err(Incomplete::Stats(stats.len()));
    }
    let children = match tree.nvlists(CHILDREN) {
        Some(children) if depth < DEEPEST => children
            .iter()
            .map(|child| device(child, depth + 1))
            .collect::<Result<_, _>>()?,
        _ => Vec::new(),
    };
    Ok(Device {
        kind: kind.to_owned(),
        path: tree.string(PATH).map(str::to_owned),
        health: Health::of(stats[STAT.state], stats[STAT.aux]),
        errors: Errors {
            read: stats[STAT.read_errors],
            write: stats[STAT.write_errors],
            checksum: stats[STAT.checksum_errors],
        },
        children,
    })
}

/// The scan `stats` say, `pool_scan_stat_t`: its function, its state, then
/// its times, the bytes to examine and examined, skipped and processed,
/// and its errors.
fn scan(stats: &[u64]) -> Result<Scan, Incomplete> {
    let [
        function,
        phase,
        _,
        _,
        to_examine,
        examined,
        _,
        _,
        errors,
        ..,
    ] = *stats
    else {
        return Err(Incomplete::ScanStats(stats.len()));
    };
    let what = match function {
        1 => Scanned::Scrub,
        2 => Scanned::Resilver,
        3 => Scanned::ErrorScrub,
        _ => return Ok(Scan::None),
    };
    Ok(match phase {
        1 | 4 => Scan::Running {
            what,
            examined,
            to_examine,
        },
        2 => Scan::Finished { what, errors },
        3 => Scan::Cancelled { what },
        _ => Scan::None,
    })
}

impl PoolState {
    /// The pool's health: its root vdev's.
    #[must_use]
    pub fn health(&self) -> Health {
        self.root.health
    }

    /// Every leaf that is not online or met an error, with what it met:
    /// what a person is told to look at.
    #[must_use]
    pub fn troubled(&self) -> Vec<&Device> {
        let mut found = Vec::new();
        collect(&self.root, &mut found);
        found
    }

    /// Whether the pool is healthy: online, every device online and
    /// without an error, no data lost.
    #[must_use]
    pub fn healthy(&self) -> bool {
        self.health() == Health::Online && self.troubled().is_empty() && self.permanent_errors == 0
    }

    /// Its leaves -- every disk, partition or file, no hole a removal left
    /// and no indirect vdev (`zpool_collect_leaves()`, `libzfs_pool.c`) --
    /// split into the paths of those ZFS can write to ([`Health::writable`])
    /// and the others: what a trim is given, and what it leaves to the
    /// health check. OpenZFS refuses a whole trim for one leaf it cannot
    /// write to.
    #[must_use]
    pub fn leaves(&self) -> (Vec<&str>, Vec<&Device>) {
        let mut found = Vec::new();
        leaves(&self.root, &mut found);
        let (writable, others): (Vec<&Device>, Vec<&Device>) = found
            .into_iter()
            .partition(|leaf| leaf.health.writable() && leaf.path.is_some());
        (
            writable
                .iter()
                .filter_map(|leaf| leaf.path.as_deref())
                .collect(),
            others,
        )
    }
}

/// The vdevs a removal leaves behind, which are no device
/// (`VDEV_TYPE_HOLE`, `VDEV_TYPE_INDIRECT`).
const NO_DEVICE: [&str; 2] = ["hole", "indirect"];

/// The leaves beneath `device` that are devices, put in `found`.
fn leaves<'a>(device: &'a Device, found: &mut Vec<&'a Device>) {
    if device.children.is_empty() {
        if !NO_DEVICE.contains(&device.kind.as_str()) {
            found.push(device);
        }
        return;
    }
    for child in &device.children {
        leaves(child, found);
    }
}

/// Why a pool found on its devices is another host's, as `zpool import`
/// decides it before it imports one without `-f`
/// (`zfs_force_import_required()`, `zpool_main.c`, OpenZFS 2.4.5) --
/// which `zpool_import_props()` does not ask, so that whoever imports
/// through the library asks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// It was not exported, and the host that imported it last is of
    /// another host ID -- 0 where it recorded none.
    Host(u64),
    /// Its multihost protection does not say that no host has it
    /// imported: its `mmp_state_t`.
    Multihost(u64),
}

impl std::fmt::Display for Claim {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::Host(0) => formatter
                .write_str("a host without a host ID imported it last and did not export it"),
            Self::Host(theirs) => write!(
                formatter,
                "the host of the host ID {theirs:08x} imported it last and did not export it"
            ),
            Self::Multihost(MMP_ACTIVE) => {
                formatter.write_str("its multihost protection says another host has it imported")
            }
            Self::Multihost(MMP_NO_HOSTID) => formatter.write_str(
                "its multihost protection cannot tell who has it, this host having no host ID",
            ),
            Self::Multihost(state) => write!(
                formatter,
                "its multihost protection is in the state {state}, not inactive"
            ),
        }
    }
}

/// Why the pool whose configuration `config` is -- as a search of its
/// devices answers it -- is another host's, the host this runs on of the
/// host ID `hostid`; none where it may be imported without force.
#[must_use]
pub fn claim(config: &NvList, hostid: u64) -> Option<Claim> {
    let info = config.nvlist(LOAD_INFO);
    // The kernel's look reads the host ID from the pool itself; the
    // label's is what an older kernel leaves.
    let theirs = info
        .and_then(|info| info.uint64(HOSTID))
        .or_else(|| config.uint64(HOSTID))
        .unwrap_or(0);
    if config.uint64(POOL_STATE) != Some(EXPORTED) && theirs != hostid {
        return Some(Claim::Host(theirs));
    }
    match info.and_then(|info| info.uint64(MMP_STATE)) {
        Some(state) if state != MMP_INACTIVE => Some(Claim::Multihost(state)),
        _ => None,
    }
}

/// The leaves beneath `device` that are not online or met an error, put in
/// `found`.
fn collect<'a>(device: &'a Device, found: &mut Vec<&'a Device>) {
    if device.children.is_empty() {
        if device.health != Health::Online || device.errors != Errors::default() {
            found.push(device);
        }
        return;
    }
    for child in &device.children {
        collect(child, found);
    }
}

#[cfg(test)]
mod tests {
    use super::{Device, Errors, Health, Incomplete, PoolState, Room, Scan, Scanned, read};
    use crate::nvlist::{NvList, Value};

    /// A `vdev_stat_t` of the state `state`, the reason `aux`, and
    /// `errors` read, write and checksum errors.
    fn stats(state: u64, aux: u64, errors: [u64; 3]) -> Value {
        let mut numbers = vec![0; 37];
        numbers[1] = state;
        numbers[2] = aux;
        numbers[20..23].copy_from_slice(&errors);
        Value::Uint64Array(numbers)
    }

    /// A configuration as `zpool_get_config()` answers one of a mirror of
    /// two partitions, the second `second` with `errors`.
    fn config(second: (u64, u64), errors: [u64; 3], scan: Option<[u64; 9]>) -> NvList {
        let leaf = |path: &str, state: (u64, u64), errors| {
            NvList::new()
                .with("type", Value::String("disk".to_owned()))
                .with("path", Value::String(path.to_owned()))
                .with("vdev_stats", stats(state.0, state.1, errors))
        };
        let mirror = NvList::new()
            .with("type", Value::String("mirror".to_owned()))
            .with("vdev_stats", stats(6, 0, [0; 3]))
            .with(
                "children",
                Value::NvListArray(vec![
                    leaf("/dev/vdb1", (7, 0), [0; 3]),
                    leaf("/dev/vdc1", second, errors),
                ]),
            );
        let mut root = NvList::new()
            .with("type", Value::String("root".to_owned()))
            .with("vdev_stats", stats(6, 0, [0; 3]))
            .with("children", Value::NvListArray(vec![mirror]));
        if let Some(scan) = scan {
            root.add("scan_stats", Value::Uint64Array(scan.to_vec()));
        }
        NvList::new()
            .with("name", Value::String("data".to_owned()))
            .with("pool_guid", Value::Uint64(42))
            .with("error_count", Value::Uint64(0))
            .with("vdev_tree", Value::NvList(root))
    }

    /// Verifies: REQ-ZFS-3. Technique: decision table of
    /// `zpool_state_to_name`. Oracle: specification (`libzfs_pool.c`,
    /// OpenZFS 2.4.5).
    #[test]
    fn each_state_and_reason_is_the_health_zpool_names_it() {
        let table = [
            (0, 0, Health::Unknown, "UNKNOWN"),
            (1, 0, Health::Offline, "OFFLINE"),
            (2, 0, Health::Offline, "OFFLINE"),
            (3, 0, Health::Removed, "REMOVED"),
            (4, 2, Health::Faulted, "FAULTED"),
            (4, 13, Health::Faulted, "FAULTED"),
            (4, 15, Health::Split, "SPLIT"),
            (4, 1, Health::Unavailable, "UNAVAIL"),
            (5, 0, Health::Faulted, "FAULTED"),
            (6, 0, Health::Degraded, "DEGRADED"),
            (7, 0, Health::Online, "ONLINE"),
            (8, 0, Health::Unknown, "UNKNOWN"),
        ];
        for (state, aux, health, word) in table {
            assert_eq!(Health::of(state, aux), health, "{state} {aux}");
            assert_eq!(health.word(), word);
        }
    }

    /// Verifies: REQ-ZFS-3. Technique: equivalence partitioning, a mirror
    /// with one partition gone. Oracle: specification (the `vdev_stat_t`
    /// and `pool_scan_stat_t` of `<sys/fs/zfs.h>`).
    #[test]
    fn a_degraded_mirror_is_read_with_its_missing_partition() {
        let state = read(&config(
            (4, 1),
            [3, 0, 1],
            Some([2, 1, 0, 0, 800, 200, 0, 0, 0]),
        ));
        let missing = Device {
            kind: "disk".to_owned(),
            path: Some("/dev/vdc1".to_owned()),
            health: Health::Unavailable,
            errors: Errors {
                read: 3,
                write: 0,
                checksum: 1,
            },
            children: Vec::new(),
        };
        let state = state.expect("read");
        assert_eq!(state.name, "data");
        assert_eq!(state.guid, 42);
        assert_eq!(state.health(), Health::Degraded);
        assert_eq!(state.troubled(), vec![&missing]);
        assert!(!state.healthy());
        assert_eq!(
            state.scan,
            Scan::Running {
                what: Scanned::Resilver,
                examined: 200,
                to_examine: 800
            }
        );
        let (writable, others) = state.leaves();
        assert_eq!(writable, ["/dev/vdb1"]);
        assert_eq!(others, [&missing]);
    }

    /// Verifies: REQ-ZFS-3. Technique: equivalence partitioning of each
    /// scan's function and state. Oracle: specification
    /// (`pool_scan_func_t`, `dsl_scan_state_t`).
    #[test]
    fn each_scan_is_read_as_it_runs_ended_or_was_cancelled() {
        let scanned = |function, state| {
            read(&config(
                (7, 0),
                [0; 3],
                Some([function, state, 0, 0, 10, 5, 0, 0, 2]),
            ))
            .map(|state| state.scan)
        };
        assert_eq!(
            scanned(1, 2),
            Ok(Scan::Finished {
                what: Scanned::Scrub,
                errors: 2
            })
        );
        assert_eq!(
            scanned(3, 3),
            Ok(Scan::Cancelled {
                what: Scanned::ErrorScrub
            })
        );
        assert_eq!(
            scanned(1, 4),
            Ok(Scan::Running {
                what: Scanned::Scrub,
                examined: 5,
                to_examine: 10
            })
        );
        assert_eq!(scanned(0, 1), Ok(Scan::None));
        assert_eq!(scanned(1, 0), Ok(Scan::None));
        let healthy = read(&config((7, 0), [0; 3], None));
        assert_eq!(healthy.as_ref().map(|state| state.scan), Ok(Scan::None));
        assert_eq!(healthy.map(|state| state.healthy()), Ok(false));
    }

    /// Verifies: REQ-ZFS-3. Technique: error guessing, each part of a
    /// configuration taken away. Oracle: specification.
    #[test]
    fn a_configuration_without_what_a_pool_s_holds_is_refused() {
        let whole = config((7, 0), [0; 3], Some([1; 9]));
        for name in ["name", "pool_guid", "vdev_tree"] {
            let pairs = whole
                .pairs()
                .iter()
                .filter(|(held, _)| held != name)
                .fold(NvList::new(), |list, (held, value)| {
                    list.with(held, value.clone())
                });
            assert!(
                matches!(read(&pairs), Err(Incomplete::Missing(_))),
                "{name}"
            );
        }
        let short = NvList::new()
            .with("name", Value::String("p".to_owned()))
            .with("pool_guid", Value::Uint64(1))
            .with(
                "vdev_tree",
                Value::NvList(
                    NvList::new()
                        .with("type", Value::String("root".to_owned()))
                        .with("vdev_stats", Value::Uint64Array(vec![0; 5])),
                ),
            );
        assert_eq!(read(&short), Err(Incomplete::Stats(5)));
        let scan = config((7, 0), [0; 3], None).with(
            "vdev_tree",
            Value::NvList(
                NvList::new()
                    .with("type", Value::String("root".to_owned()))
                    .with("vdev_stats", stats(7, 0, [0; 3]))
                    .with("scan_stats", Value::Uint64Array(vec![1; 3])),
            ),
        );
        assert_eq!(read(&scan), Err(Incomplete::ScanStats(3)));
        let child = config((7, 0), [0; 3], None).with(
            "vdev_tree",
            Value::NvList(
                NvList::new()
                    .with("type", Value::String("root".to_owned()))
                    .with("vdev_stats", stats(7, 0, [0; 3]))
                    .with(
                        "children",
                        Value::NvListArray(vec![
                            NvList::new().with("vdev_stats", stats(7, 0, [0; 3])),
                        ]),
                    ),
            ),
        );
        assert_eq!(read(&child), Err(Incomplete::Missing("type")));
    }

    /// Verifies: REQ-ZFS-11. Technique: boundary value analysis of the
    /// room. Oracle: specification (the room watch's: `used` against
    /// `used` and `available` of the root dataset, rounded down).
    #[test]
    fn the_room_is_said_in_whole_per_cent_rounded_down() {
        let percent = |used, available| Room { used, available }.percent();
        assert_eq!(percent(0, 0), None);
        assert_eq!(percent(0, 1), Some(0));
        assert_eq!(percent(899, 101), Some(89));
        assert_eq!(percent(900, 100), Some(90));
        assert_eq!(percent(1, 0), Some(100));
        assert_eq!(percent(u64::MAX, u64::MAX), Some(50));
        assert_eq!(percent(u64::MAX, 0), Some(100));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: Q-509 (the headroom kept free of every dataset) and
        /// the room watch of Q-296 against what is left beside it.
        /// Technique: property over any `used`, `available` and headroom.
        /// Oracle: invariant (the datasets' room is the whole less the
        /// headroom the root's `used` counts, and equal to it without a
        /// headroom; how full it is never above how full the whole is, the
        /// headroom kept empty).
        #[test]
        fn the_datasets_room_is_the_whole_less_the_headroom(
            used in proptest::prelude::any::<u64>(),
            available in proptest::prelude::any::<u64>(),
            headroom in proptest::prelude::any::<u64>(),
        ) {
            let room = Room { used, available };
            let beside = room.beside(headroom);
            proptest::prop_assert_eq!(
                u128::from(beside.whole()),
                (u128::from(used) - u128::from(headroom.min(used)) + u128::from(available))
                    .min(u128::from(u64::MAX))
            );
            proptest::prop_assert_eq!(beside.available, available);
            proptest::prop_assert_eq!(room.beside(0), room);
            if let (Some(whole), Some(left)) = (room.percent(), beside.percent()) {
                proptest::prop_assert!(left <= whole);
            }
        }

        /// Verifies: roadmap M10.24's share of a hub, taken of what is
        /// left beside the headroom (Q-509). Technique: property over any
        /// room and count of machines. Oracle: invariant (the shares of
        /// every machine together never exceed nine tenths of the room,
        /// and one more machine never gives a larger share).
        #[test]
        fn the_shares_of_every_machine_stay_within_nine_tenths(
            used in proptest::prelude::any::<u64>(),
            available in proptest::prelude::any::<u64>(),
            parts in 1_u64..1000,
        ) {
            let room = Room { used, available };
            let share = room.shared(parts);
            proptest::prop_assert!(
                u128::from(share) * u128::from(parts) <= u128::from(room.whole()) * 9 / 10
            );
            proptest::prop_assert!(room.shared(parts + 1) <= share);
            proptest::prop_assert_eq!(room.shared(0), room.shared(1));
        }
    }

    /// Verifies: Q-509 and roadmap M10.24. Technique: boundary value
    /// analysis of a pool of 1000 bytes with a headroom of a tenth.
    /// Oracle: specification (the watch's 90 % reached at nine tenths of
    /// what is left; a hub's share of nine tenths of it).
    #[test]
    fn a_pool_with_its_headroom_is_full_at_nine_tenths_of_what_is_left() {
        let room = |used| Room {
            used,
            available: 1000 - used,
        };
        // A tenth held back: 900 bytes for the datasets, full at 810.
        assert_eq!(room(100 + 809).beside(100).percent(), Some(89));
        assert_eq!(room(100 + 810).beside(100).percent(), Some(90));
        assert_eq!(room(100 + 900).beside(100).percent(), Some(100));
        // Without it, the same pool is full at 900.
        assert_eq!(room(900).percent(), Some(90));
        assert_eq!(room(100).beside(100).whole(), 900);
        assert_eq!(room(100).beside(100).shared(2), 405);
        assert_eq!(room(100).beside(1000).whole(), 900);
    }

    /// A leaf `kind` of `path`, `health`.
    fn leaf(kind: &str, path: Option<&str>, health: Health) -> Device {
        Device {
            kind: kind.to_owned(),
            path: path.map(str::to_owned),
            health,
            errors: Errors::default(),
            children: Vec::new(),
        }
    }

    /// Verifies: REQ-ZFS-8. Technique: equivalence partitioning of a
    /// leaf's health, and of what a removal leaves. Oracle: specification
    /// (`zpool_collect_leaves()`; the trim's of 2026-12-22: `ONLINE` and
    /// `DEGRADED` named, `OFFLINE`, `UNAVAIL`, `FAULTED`, `REMOVED` left).
    #[test]
    fn a_trim_is_given_the_leaves_zfs_can_write_to_and_no_other() {
        let online = leaf("disk", Some("/dev/vdb1"), Health::Online);
        let degraded = leaf("disk", Some("/dev/vdc1"), Health::Degraded);
        let file = leaf("file", Some("/srv/pool"), Health::Online);
        let gone = [
            leaf("disk", Some("/dev/vdd1"), Health::Offline),
            leaf("disk", Some("/dev/vde1"), Health::Unavailable),
            leaf("disk", None, Health::Faulted),
            leaf("disk", Some("/dev/vdf1"), Health::Removed),
        ];
        let state = PoolState {
            name: "data".to_owned(),
            guid: 1,
            root: Device {
                kind: "root".to_owned(),
                path: None,
                health: Health::Degraded,
                errors: Errors::default(),
                children: [
                    Device {
                        kind: "mirror".to_owned(),
                        path: None,
                        health: Health::Degraded,
                        errors: Errors::default(),
                        children: vec![online.clone(), gone[0].clone(), gone[1].clone()],
                    },
                    leaf("hole", None, Health::Online),
                    leaf("indirect", None, Health::Online),
                    degraded.clone(),
                    file.clone(),
                    gone[2].clone(),
                    gone[3].clone(),
                ]
                .to_vec(),
            },
            scan: Scan::None,
            permanent_errors: 0,
        };
        let (writable, others) = state.leaves();
        assert_eq!(writable, ["/dev/vdb1", "/dev/vdc1", "/srv/pool"]);
        assert_eq!(others, gone.iter().collect::<Vec<_>>());
        for health in [Health::Split, Health::Unknown] {
            assert!(!health.writable(), "{health:?}");
        }
        // A writable leaf ZFS names no path of is no device to hand it.
        let unnamed = PoolState {
            root: leaf("disk", None, Health::Online),
            ..state
        };
        assert_eq!(unnamed.leaves(), (Vec::new(), vec![&unnamed.root]));
    }

    /// Verifies: REQ-ZFS-3. Technique: equivalence partitioning of lost
    /// data. Oracle: specification (`zpool status -v`'s permanent errors).
    #[test]
    fn a_whole_pool_is_healthy_only_while_it_lost_no_data() {
        let state = PoolState {
            name: String::new(),
            guid: 0,
            root: leaf("root", None, Health::Online),
            scan: Scan::None,
            permanent_errors: 0,
        };
        assert_eq!(state.troubled(), Vec::<&Device>::new());
        assert!(state.healthy());
        assert!(
            !PoolState {
                permanent_errors: 1,
                ..state
            }
            .healthy()
        );
    }

    /// The configuration of a pool found on its devices: its `state`, the
    /// host ID its label says, and its load information's host ID and
    /// multihost state, each where it is.
    fn found(state: Option<u64>, label: Option<u64>, info: (Option<u64>, Option<u64>)) -> NvList {
        let mut load = NvList::new();
        if let Some(hostid) = info.0 {
            load.add("hostid", Value::Uint64(hostid));
        }
        if let Some(mmp) = info.1 {
            load.add("mmp_state", Value::Uint64(mmp));
        }
        let mut config = NvList::new().with("load_info", Value::NvList(load));
        if let Some(state) = state {
            config.add("state", Value::Uint64(state));
        }
        if let Some(hostid) = label {
            config.add("hostid", Value::Uint64(hostid));
        }
        config
    }

    /// Verifies: REQ-ZFS-10. Technique: decision table of
    /// `zfs_force_import_required()` -- the pool's state, whose host ID
    /// is read, and the multihost state. Oracle: specification
    /// (`zpool_main.c`, OpenZFS 2.4.5).
    #[test]
    fn a_pool_another_host_holds_is_claimed_as_zpool_import_decides() {
        const OURS: u64 = 0x00c0_ffee;
        const THEIRS: u64 = 0x0bad_cafe;
        let (active, exported, destroyed) = (Some(0), Some(1), Some(2));
        let table = [
            // Ours, last imported here: the load information's ID first.
            (found(active, Some(THEIRS), (Some(OURS), None)), None),
            (found(active, Some(OURS), (None, None)), None),
            (
                found(active, Some(OURS), (Some(THEIRS), None)),
                Some(super::Claim::Host(THEIRS)),
            ),
            (
                found(active, None, (None, None)),
                Some(super::Claim::Host(0)),
            ),
            (
                found(None, Some(THEIRS), (None, None)),
                Some(super::Claim::Host(THEIRS)),
            ),
            (
                found(destroyed, Some(THEIRS), (None, None)),
                Some(super::Claim::Host(THEIRS)),
            ),
            // Exported: any host's to take, unless multihost says other.
            (found(exported, Some(THEIRS), (Some(THEIRS), None)), None),
            (found(exported, None, (None, Some(1))), None),
            (
                found(exported, None, (None, Some(0))),
                Some(super::Claim::Multihost(0)),
            ),
            (
                found(active, Some(OURS), (None, Some(2))),
                Some(super::Claim::Multihost(2)),
            ),
            (
                found(exported, None, (None, Some(9))),
                Some(super::Claim::Multihost(9)),
            ),
        ];
        for (config, claim) in table {
            assert_eq!(super::claim(&config, OURS), claim, "{config:?}");
        }
        // No load information at all: the label's ID alone.
        let bare = NvList::new()
            .with("state", Value::Uint64(0))
            .with("hostid", Value::Uint64(OURS));
        assert_eq!(super::claim(&bare, OURS), None);
        let said = [
            (
                super::Claim::Host(0),
                "a host without a host ID imported it last and did not export it",
            ),
            (
                super::Claim::Host(THEIRS),
                "the host of the host ID 0badcafe imported it last and did not export it",
            ),
            (
                super::Claim::Multihost(0),
                "its multihost protection says another host has it imported",
            ),
            (
                super::Claim::Multihost(2),
                "its multihost protection cannot tell who has it, this host having no host ID",
            ),
            (
                super::Claim::Multihost(9),
                "its multihost protection is in the state 9, not inactive",
            ),
        ];
        for (claim, words) in said {
            assert_eq!(claim.to_string(), words);
        }
    }
}
