// SPDX-License-Identifier: Apache-2.0

//! The properties of a dataset by what it holds (roadmap M19.20, research
//! zfs-tuning §5.2, Q-507): one table, [`PROFILES`], a row for each kind
//! of data a dataset holds -- the words a configuration's `holds` writes,
//! and what atomos keeps of its own -- which the pool's import gives each
//! dataset where its configuration changed them since atomos last gave
//! them, and which the storage module's page shows as it is
//! ([`rendered`]); and the properties a copy received from another machine
//! is held under ([`RECEIVED`]), which the act that receives it reads.
//!
//! Each value is OpenZFS's own name and spelling (zfsprops(7); the
//! coordinator's C51-b (4)): a person who reads the page reads ZFS's manual
//! word for word. A dataset's role needs no key of its own: what it holds
//! places it -- the journal's and a cluster's on the pool that holds the
//! machine's state, a copy received on the pool that holds its site's
//! backups ([`super::role::Role`]).
//!
//! `direct` is no column: it stays OpenZFS's own, `standard`, on every
//! dataset while the image ships `zfs_dio_enabled=0`, with which OpenZFS
//! takes every request through the ARC whatever the property says (the
//! coordinator's R141-3, D-20261230-0913); the block that lifts it
//! measures `always` for the database and the virtual machines' rows.

use super::Workload;

/// What a dataset holds, which its properties follow: the key of
/// [`PROFILES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holding {
    /// Files of every kind: a dataset declared without `holds`, and each
    /// place atomos keeps a machine's state in that has no row of its own
    /// -- a place its services keep (decision 0094), a service's of the
    /// project's (M3.22).
    Files,
    /// What a declared dataset's `holds` says.
    Declared(Workload),
    /// The journal's files (Q-136), which journald writes in place through
    /// the pages it maps.
    Journal,
    /// A cluster member's k3s state: etcd's data, k3s's own files and the
    /// images' (decision 0148).
    Cluster,
}

impl Holding {
    /// Every kind, in the table's order.
    pub const ALL: [Self; 8] = [
        Self::Files,
        Self::Declared(Workload::Media),
        Self::Declared(Workload::Archive),
        Self::Declared(Workload::Database),
        Self::Declared(Workload::Vm),
        Self::Declared(Workload::Logs),
        Self::Journal,
        Self::Cluster,
    ];

    /// How the table heads its row.
    #[must_use]
    pub fn heading(self) -> &'static str {
        match self {
            Self::Files => "files of every kind (no `holds`)",
            Self::Declared(Workload::Media) => "`holds: media`",
            Self::Declared(Workload::Archive) => "`holds: archive`",
            Self::Declared(Workload::Database) => "`holds: database`",
            Self::Declared(Workload::Vm) => "`holds: vm`",
            Self::Declared(Workload::Logs) => "`holds: logs`",
            Self::Journal => "the journal's",
            Self::Cluster => "a cluster member's k3s state",
        }
    }
}

/// The properties a kind of data is held under, each OpenZFS's own name
/// and value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    /// What it is for.
    pub holding: Holding,
    /// The largest block a file's data is written in.
    pub recordsize: &'static str,
    /// How its blocks are compressed.
    pub compression: &'static str,
    /// How its synchronous writes are logged.
    pub logbias: &'static str,
    /// What of it the ARC keeps.
    pub primarycache: &'static str,
    /// What of it an L2ARC keeps, where the pool has one.
    pub secondarycache: &'static str,
    /// Why, with the record that decides it.
    pub because: &'static str,
}

/// The properties every profile sets, in the order a dataset is given
/// them and the page shows them.
pub const PROPERTIES: [&str; 5] = [
    "recordsize",
    "compression",
    "logbias",
    "primarycache",
    "secondarycache",
];

impl Profile {
    /// Each property it sets, in [`PROPERTIES`]' order, and its value.
    #[must_use]
    pub fn properties(&self) -> [(&'static str, &'static str); 5] {
        let [record, compression, logbias, primary, secondary] = PROPERTIES;
        [
            (record, self.recordsize),
            (compression, self.compression),
            (logbias, self.logbias),
            (primary, self.primarycache),
            (secondary, self.secondarycache),
        ]
    }
}

/// Files of every kind: OpenZFS's own but for LZ4, the root's.
const FILES: Profile = Profile {
    holding: Holding::Files,
    recordsize: "128K",
    compression: "lz4",
    logbias: "latency",
    primarycache: "all",
    secondarycache: "all",
    because: "OpenZFS's own but for LZ4, which gives up early on what does not compress \
              (decision 0054); a small file is one block of its own size whatever the record",
};

/// The profile of `holds: media`.
const MEDIA: Profile = Profile {
    holding: Holding::Declared(Workload::Media),
    recordsize: "1M",
    compression: "lz4",
    logbias: "latency",
    primarycache: "all",
    secondarycache: "metadata",
    because: "large files read and written whole: objects of 8 MiB read back 3.4 times as fast \
             at 1M as at 128K, written as fast into as much room (measurement 0608); an L2ARC \
             keeps what is read again, not a film read once",
};

/// The profile of `holds: archive`.
const ARCHIVE: Profile = Profile {
    holding: Holding::Declared(Workload::Archive),
    recordsize: "1M",
    compression: "zstd",
    logbias: "latency",
    primarycache: "metadata",
    secondarycache: "metadata",
    because: "written once and read rarely: Zstandard compresses the image's programs 1.88 to 1 \
             at 1M where LZ4 does 1.53 (measurement 0608), paid once as they are written, and \
             the caches kept for what is read again",
};

/// The profile of `holds: database`.
const DATABASE: Profile = Profile {
    holding: Holding::Declared(Workload::Database),
    recordsize: "32K",
    compression: "lz4",
    logbias: "latency",
    primarycache: "all",
    secondarycache: "all",
    because: "PostgreSQL's pages of 8 KiB written in place: at 32K pgbench ran 5,073 and 5,249 \
             transactions a second in two passes for 32 to 33 sectors each, 16K 19 and 27 % \
             fewer for as many, 64K 11 and 5 % more for 29 and 44 % more sectors, and \
             `logbias=throughput` 10 to 13 % fewer (measurement 0608, roadmap M19.7); \
             PostgreSQL reads through the cache, so the ARC keeps its data",
};

/// The profile of `holds: vm`.
const VM: Profile = Profile {
    holding: Holding::Declared(Workload::Vm),
    recordsize: "64K",
    compression: "lz4",
    logbias: "latency",
    primarycache: "all",
    secondarycache: "all",
    because: "a virtual machine's disk image, read and written at random in a guest's blocks: at \
             64K a guest's loads of 4 KiB and 64 KiB ran 51 % and 63 % more operations than at \
             16K and 29 % and 25 % more than at 128K, compressed 1.77 to 1 (measurement 0608, \
             decision 0371)",
};

/// The profile of `holds: logs`.
const LOGS: Profile = Profile {
    holding: Holding::Declared(Workload::Logs),
    recordsize: "128K",
    compression: "zstd",
    logbias: "latency",
    primarycache: "metadata",
    secondarycache: "metadata",
    because: "appended to and read seldom: Zstandard compresses a journal 7.0 and 6.5 to 1 \
             where LZ4 does 4.9 and 4.7 (measurement 0608), and the caches kept for what is read again",
};

/// The profile of the journal's files.
const JOURNAL: Profile = Profile {
    holding: Holding::Journal,
    recordsize: "128K",
    compression: "zstd",
    logbias: "latency",
    primarycache: "all",
    secondarycache: "all",
    because: "the record size OpenZFS's own: under logins a smaller one writes no less and \
              its backup's stream grows (speed-r16, speed-r20); Zstandard compresses a journal \
              7.0 and 6.5 to 1 where LZ4 does 4.9 and 4.7, in two runs, for 2 to 30 ms more on \
              3 MB (measurement 0608), so its reservation holds more of its history; journald reads what it maps \
              through the cache",
};

/// The profile of a cluster member's k3s state.
const CLUSTER: Profile = Profile {
    holding: Holding::Cluster,
    recordsize: "128K",
    compression: "lz4",
    logbias: "latency",
    primarycache: "all",
    secondarycache: "all",
    because: "etcd, k3s's files and the images' in one dataset, with ZFS's own values \
              (decision 0148): a record for etcd's writes alone waits for a dataset of its \
              own and its measurement (roadmap M5.234, M19.20)",
};

/// The table: a row for each kind of data a dataset holds, in
/// [`Holding::ALL`]'s order.
pub const PROFILES: [Profile; 8] = [FILES, MEDIA, ARCHIVE, DATABASE, VM, LOGS, JOURNAL, CLUSTER];

/// The profile of what a dataset holds: a row for each, so that a kind
/// added without one does not compile.
#[must_use]
pub const fn of(holding: Holding) -> &'static Profile {
    match holding {
        Holding::Files => &FILES,
        Holding::Declared(Workload::Media) => &MEDIA,
        Holding::Declared(Workload::Archive) => &ARCHIVE,
        Holding::Declared(Workload::Database) => &DATABASE,
        Holding::Declared(Workload::Vm) => &VM,
        Holding::Declared(Workload::Logs) => &LOGS,
        Holding::Journal => &JOURNAL,
        Holding::Cluster => &CLUSTER,
    }
}

impl Profile {
    /// Its properties, each its name and its value, as a dataset is given
    /// them.
    #[must_use]
    pub fn given(&self) -> Vec<(&'static str, String)> {
        self.properties()
            .map(|(property, value)| (property, value.to_owned()))
            .to_vec()
    }
}

/// The properties a dataset the configuration declares is given: its
/// `holds`' profile; or, where it writes ZFS's own (`zfs`, never beside
/// `holds`), the profile of files of every kind with each property the
/// block writes over it, and the block's others after -- so that a dataset
/// that stops saying a profile's property is given the profile's again at
/// the next start. A property of the block no profile sets, written and
/// then taken out, stays on the dataset as it was: ZFS's inheritance,
/// which would give it back, is not asked by atomos's binding (roadmap
/// M19.20's note).
#[must_use]
pub fn declared(
    holds: Option<Workload>,
    zfs: Option<&super::zfs::Properties>,
) -> Vec<(&'static str, String)> {
    let holding = holds.map_or(Holding::Files, Holding::Declared);
    let mut given = of(holding).given();
    for (property, value) in zfs.map_or_default(super::zfs::Properties::written) {
        match given.iter_mut().find(|(one, _)| *one == property) {
            Some(slot) => slot.1 = value,
            None => given.push((property, value)),
        }
    }
    given
}

/// The properties a copy received from another machine is held under,
/// OpenZFS's own names and values (decision 0127 point 9, decision 0058):
/// read-only and never mounted by itself, so that nothing writes a copy and
/// nothing finds it by its mount; no volume a device the kernel and udev
/// read; and only its metadata cached, as it is read only to be sent or
/// restored. A raw stream keeps the sender's record size and compression,
/// so no row of [`PROFILES`] applies to it (research zfs-tuning §7.5).
/// What receives a copy reads this list (roadmap M19.20, 47-copypath).
pub const RECEIVED: [(&str, &str); 4] = [
    ("readonly", "on"),
    ("canmount", "noauto"),
    ("volmode", "none"),
    ("primarycache", "metadata"),
];

/// The table as the storage module's page shows it: a row each of
/// [`PROFILES`], a column each of [`PROPERTIES`] after what it holds, and
/// why; then the properties of a copy received.
#[must_use]
pub fn rendered() -> String {
    let mut table = String::from("| Holds |");
    for property in PROPERTIES {
        table.push_str(" `");
        table.push_str(property);
        table.push_str("` |");
    }
    table.push_str(" Why |\n| --- |");
    table.push_str(&" --- |".repeat(PROPERTIES.len() + 1));
    for profile in &PROFILES {
        table.push_str("\n| ");
        table.push_str(profile.holding.heading());
        table.push_str(" |");
        for (_, value) in profile.properties() {
            table.push_str(" `");
            table.push_str(value);
            table.push_str("` |");
        }
        table.push(' ');
        table.push_str(profile.because);
        table.push_str(" |");
    }
    table.push_str("\n| a copy received |");
    let received = RECEIVED
        .iter()
        .map(|(property, value)| format!("`{property}={value}`"))
        .collect::<Vec<_>>()
        .join(", ");
    table.push(' ');
    table.push_str(&received);
    table.push_str(
        " | | | | | kept for its machine, never written here (decision 0127 point 9, decision \
         0058): what the act that receives a copy gives it (roadmap M19.20, 47-copypath); until \
         that act, the hub's delegation makes its received tree `readonly=on`, `volmode=none`, \
         `canmount=off` |\n",
    );
    table
}

#[cfg(test)]
mod tests {
    use super::{Holding, PROFILES, PROPERTIES, RECEIVED, Workload, of, rendered};

    /// Verifies: roadmap M19.20 (a profile for each kind of data a dataset
    /// holds, one table). Technique: decision table -- each kind by each
    /// property. Oracle: specification (research zfs-tuning §5.2 as
    /// measurement 0608 and speed-r16/r20 decided it; decision 0148 for
    /// the cluster's; OpenZFS's own values where a row says so).
    #[test]
    fn each_kind_of_data_is_held_under_its_row_s_properties() {
        // (recordsize, compression, logbias, primarycache, secondarycache)
        let expected = [
            (Holding::Files, ["128K", "lz4", "latency", "all", "all"]),
            (
                Holding::Declared(Workload::Media),
                ["1M", "lz4", "latency", "all", "metadata"],
            ),
            (
                Holding::Declared(Workload::Archive),
                ["1M", "zstd", "latency", "metadata", "metadata"],
            ),
            (
                Holding::Declared(Workload::Database),
                ["32K", "lz4", "latency", "all", "all"],
            ),
            (
                Holding::Declared(Workload::Vm),
                ["64K", "lz4", "latency", "all", "all"],
            ),
            (
                Holding::Declared(Workload::Logs),
                ["128K", "zstd", "latency", "metadata", "metadata"],
            ),
            (Holding::Journal, ["128K", "zstd", "latency", "all", "all"]),
            (Holding::Cluster, ["128K", "lz4", "latency", "all", "all"]),
        ];
        assert_eq!(expected.map(|(holding, _)| holding), Holding::ALL);
        for (holding, values) in expected {
            let given = of(holding).properties();
            assert_eq!(
                given.map(|(property, _)| property),
                PROPERTIES,
                "{holding:?}"
            );
            assert_eq!(given.map(|(_, value)| value), values, "{holding:?}");
        }
    }

    /// Verifies: roadmap M19.20 (one row each, in the table's order, each
    /// naming the record that decides it, and each value one ZFS takes).
    /// Technique: combinatorial (every row by every property). Oracle:
    /// specification (zfsprops(7)'s values: a power of two from 512 B to
    /// 16 MiB, `lz4` or `zstd`, `latency` or `throughput`, `all`,
    /// `metadata` or `none`).
    #[test]
    fn every_row_is_its_own_kind_s_names_its_record_and_writes_values_zfs_takes() {
        assert_eq!(PROFILES.map(|profile| profile.holding), Holding::ALL);
        for profile in &PROFILES {
            assert!(
                ["measurement ", "decision ", "speed-r", "roadmap M"]
                    .iter()
                    .any(|record| profile.because.contains(record)),
                "{:?} names no record: {}",
                profile.holding,
                profile.because
            );
            // ZFS's own spelling: a number of kibibytes or mebibytes.
            let bytes = profile
                .recordsize
                .strip_suffix('K')
                .map(|count| (count, 1_u64 << 10))
                .or_else(|| {
                    profile
                        .recordsize
                        .strip_suffix('M')
                        .map(|count| (count, 1 << 20))
                })
                .and_then(|(count, unit)| count.parse::<u64>().ok()?.checked_mul(unit));
            assert!(
                bytes.is_some_and(|bytes| bytes.is_power_of_two()
                    && (super::super::zfs::SMALLEST_RECORD..=super::super::zfs::LARGEST_BLOCK)
                        .contains(&bytes)),
                "{:?}: {}",
                profile.holding,
                profile.recordsize
            );
            assert!(["lz4", "zstd"].contains(&profile.compression));
            assert!(["latency", "throughput"].contains(&profile.logbias));
            for cached in [profile.primarycache, profile.secondarycache] {
                assert!(["all", "metadata", "none"].contains(&cached), "{cached}");
            }
        }
    }

    /// Verifies: acts-r6 and S-WORD-3 (every property atomos gives a pool,
    /// its root and its datasets, a copy received among them, is named as
    /// the pinned OpenZFS names it). Technique: exhaustive over the lists.
    /// Oracle: tool output -- `zpool get` and `zfs get -H -o property all`
    /// of OpenZFS 2.4.5 on the pooled machine.
    #[test]
    fn every_property_atomos_gives_is_one_the_pinned_openzfs_names() {
        let datasets = super::super::zfs::tests::openzfs_s_names();
        let pools: Vec<&str> = include_str!("../../../tests/fixtures/openzfs/pool-properties")
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
            .collect();
        let given = PROPERTIES
            .iter()
            .chain(RECEIVED.iter().map(|(property, _)| property))
            .chain(
                super::super::ROOT_PROPERTIES
                    .iter()
                    .map(|(property, _)| property),
            );
        for property in given {
            assert!(datasets.contains(property), "{property}");
        }
        let created = super::super::POOL_PROPERTIES
            .iter()
            .map(|(property, _)| *property)
            .chain(["failmode", "ashift", "autotrim"]);
        for property in created {
            assert!(pools.contains(&property), "{property}");
        }
        // The breaker: a dataset's property is no pool's.
        assert!(!pools.contains(&"recordsize"));
    }

    /// Verifies: decision 0127 point 9 and decision 0058 (a copy received
    /// read-only, never mounted by itself, no device, its metadata alone
    /// cached), and the storage module's page showing the table as it is.
    /// Technique: equivalence partitioning. Oracle: specification and the
    /// page itself.
    #[test]
    fn a_copy_received_is_held_read_only_and_the_page_shows_the_table() {
        assert_eq!(
            RECEIVED,
            [
                ("readonly", "on"),
                ("canmount", "noauto"),
                ("volmode", "none"),
                ("primarycache", "metadata"),
            ]
        );
        let page = include_str!("../../../../../docs/modules/storage.md");
        assert!(
            page.contains(&rendered()),
            "docs/modules/storage.md shows the table of profiles as it is:\n{}",
            rendered()
        );
    }
}
