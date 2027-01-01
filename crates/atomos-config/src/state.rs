// SPDX-License-Identifier: Apache-2.0

//! One state model (integration review IR-1, [decision 0094]): what a
//! machine's services keep from one start to the next, in three classes,
//! written once here and derived for each machine and each unit.
//!
//! The root filesystem is a verified image with a writable layer in memory
//! over it ([`atomos-init`]), so a file a service writes under `/var/lib` is
//! gone at the next start unless something keeps it. What keeps it:
//!
//! - **Kept**, on a machine with a pool: each of [`PLACES`] a dataset of its
//!   own on the state pool, named below the pool's root as
//!   [`Place::dataset`] says and mounted at the place the service and its
//!   package know, `/var/lib/<place>` -- as PostgreSQL's databases are
//!   (Q-141). `noexec`, in the early key's encryption domain (Q-399), with
//!   room of its own ([`Place::reservation`], Q-287), never sent to a backup
//!   hub ([`crate::schema::Config::backed_up`]; the coordinator's K7 (a),
//!   D-20261230-0806-14). No program is told another path, and no bind lies
//!   between: where the data lies is the build's business alone, and
//!   systemd, which orders a unit after the mounts its `StateDirectory=` is
//!   on and requires them, gives the directory the unit's owner and mode at
//!   each start -- and, as a network's Kea starts only where its card is
//!   there, so does a rule of `tmpfiles.d` the storage module writes from
//!   each place at every start of the machine.
//! - **In memory, by design**, on a machine without a pool: the same
//!   places in the writable layer, lost at every start. Every build says so
//!   as a decision ([`crate::decisions`]); where a place whose loss a pool
//!   is declared for is among them ([`Config::keeps_holding_state`]), it
//!   warns --
//!   `state-in-memory`, of the catalogue's security category, which holds
//!   the build until it is acknowledged (decision 0154) and names every
//!   place lost. The timers' records ([`TIMERS`]) and the clock's saved
//!   time ([`CLOCK`]) cost the machine's upkeep alone ([`Loss::Upkeep`]): a
//!   run missed while it was off is not made up, and a clock that lost the
//!   time starts at its image's date until a time server answers.
//! - **Anchored**, for what must not be lost even without a pool: the last
//!   version marked good, which the TPM keeps beside the minimum
//!   version (decision 0078) -- no place of this model.
//!
//! Beside its places the model names the people's homes a machine keeps
//! ([`Config::homes`]): each of a desktop's persons' at `/home/<account>`.
//! A home is no place -- no `/var/lib` path, no unit, no dataset of this
//! model's: on a pool it lies in a dataset of the pool at the home or
//! above it (D-20261229-1348) -- and its loss is always what a pool is
//! declared for: where the machine has no pool, it lies in the writable
//! layer with everything else, and `state-in-memory` names it among what
//! holds the build ([`Home`]).
//!
//! A place is kept where losing it leaves somebody unprotected -- a lease
//! another client is handed, a zone of threats no longer refused, a
//! scanner's changed key no longer refused as changed -- or
//! where it shares the fate of what is kept beside it -- the journal
//! shipper's cursor, which a journal kept on the pool outlives -- or
//! where a person would have to give again, in whatever place they are,
//! what only they can give -- Bluetooth's bonds, each a pairing -- or
//! where systemd keeps what makes a missed run of a timer up -- a pool's
//! scrub, a backup -- and nowhere else: what a service makes again at its
//! next start is [`REBUILT`].
//!
//! A place is reached one of two ways ([`Reach`]). Most are a unit's
//! `StateDirectory=`, whose mount systemd requires: a service whose place is
//! not mounted does not start. The clock's ([`CLOCK`]) is reached by
//! `ReadWritePaths=-` and no `StateDirectory=`, so that nothing waits for
//! its mount: the floor's check, TLS and the updater stand on the clock, and
//! a pool that did not import must not keep it from starting. It is kept
//! because a start is better with it -- the clock raised to the last time it
//! was known, where the real-time clock lost it -- and no worse without:
//! the time service sets the clock from its servers either way, and the
//! image's date bounds it from below (Q-244). So its loss is upkeep
//! ([`Loss::Upkeep`]), as the timers' records' is: said, and never holding
//! the build alone.
//!
//! Every state directory a unit of an image names (`StateDirectory=`) is one
//! of [`PLACES`], one [`REBUILT`] names, one a module keeps in a dataset of
//! its own ([`OWN_DATASETS`]), or one of the named [`GAPS`]: the image's
//! audit fails one that is none ([`class`]), and holds each place's unit to
//! the owner and mode written here.
//!
//! [decision 0094]: ../../../docs/decisions/0094-one-state-model.md
//! [`atomos-init`]: ../../../docs/boot/atomos-init.md

use crate::schema::Config;

/// Whose a place is: the service that keeps it, by which [`Config::keeps`]
/// says whether a machine runs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keeper {
    /// Kea, where the machine hands addresses out.
    Leases,
    /// The DNS threat feeds' fetcher, where the machine runs DNS threat
    /// protection (decision 0089).
    Feeds,
    /// The journal's shipper, where the machine ships its journal and keeps
    /// it on a pool (roadmap M7.5): its cursor shares the journal's fate.
    /// Where the journal is in memory, so is the cursor -- both lost at a
    /// start together, which loses nothing the journal does not -- and no
    /// place is kept.
    Shipper,
    /// The atomos Network Manager, where it runs (roadmap M21.31, decision
    /// 0245): the persons' profiles and what each learnt, and what its
    /// scheduled renewal learnt of each line it dials (roadmap M21.33).
    NetworkManager,
    /// The login daemon, where it runs (roadmap M22.16, M6.36): each
    /// person's one record on the machine and the machine's naming key
    /// (decision 0316 point 4 as amended 2026-12-30), and every account's
    /// failed attempts and line of tries at the TPM (decision 0270;
    /// D-20261230-0939 as amended 2026-12-31).
    Login,
    /// The shipper of the machine's own metrics, where the journal's is
    /// kept and the machine runs a producer of them (roadmap M7.2): its
    /// buffer shares the journal's fate, as the cursor does.
    Metrics,
    /// The time service, which keeps the clock on every machine (decision
    /// 0207).
    Clock,
    /// BlueZ, where the machine has Bluetooth: the keys of what it paired.
    Bluetooth,
    /// The scan service, where the machine runs the desktop's (decision
    /// 0224): the keys of the scanners a person confirmed.
    Scans,
    /// The updater's install of the table of standing, where the machine
    /// has a pool and its image carries a table -- a project without a
    /// plane (decisions 0379 item 15 and 0415 item 6, as amended
    /// 2026-12-31). A machine without a pool keeps the table on its ESP, as
    /// the updater does its brake's ledger: never in memory alone.
    Standing,
    /// systemd itself, which keeps when each persistent calendar timer last
    /// fired (systemd.timer(5), `Persistent=`), on every machine: every
    /// image runs one -- the memory controllers' daily check -- and one with
    /// a pool runs its scrub, trim and checks, and its backups (roadmap
    /// M24.61).
    Timers,
    /// The sites' agreement member, where the machine holds a seat of its
    /// project's group (decision 0081 as amended 2026-12-31): etcd's data
    /// and the anchor's record beside them.
    SitesMember,
}

/// How a place's unit reaches it, and so whether it waits for its mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// By `StateDirectory=`: systemd orders the unit after the mounts the
    /// place is on and requires them, so a unit whose place is not mounted
    /// does not start (decision 0094).
    Required,
    /// By `ReadWritePaths=-` and no `StateDirectory=`: the unit neither
    /// waits for the place's mount nor requires it, and starts on what is
    /// at the path -- the dataset where the pool imported, the writable
    /// layer where it did not -- the image carrying the directory, its
    /// owner's. For a place a start is better with and no worse without.
    Optional,
}

/// What losing a place at a start costs: whether it is what a pool is
/// declared for, and so holds the build where it is in memory (decision
/// 0094, "In memory, by design").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loss {
    /// What a pool is declared for: its loss leaves somebody unprotected --
    /// a lease handed to another client, a listed domain answered -- or,
    /// for the journal shipper's cursor, ships the whole journal the pool
    /// keeps again, so that the receiver holds every entry many times over
    /// (the cursor is kept only where that journal is, and so is never in
    /// memory). In memory, the warning `state-in-memory` holds the build
    /// until a pool keeps the place or the configuration acknowledges it.
    Holding,
    /// The machine's own upkeep falls behind -- a run of a timer missed
    /// while the machine was off is not made up: said with the build's
    /// decisions, and named in `state-in-memory` where a place of
    /// [`Loss::Holding`] holds the build, never holding it alone.
    Upkeep,
}

/// A place a service keeps state in that outlives a start where the machine
/// has a pool: one whose loss costs what [`Place::loss`] says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// Whose it is.
    pub keeper: Keeper,
    /// Where the service and its package know it, and where its dataset is
    /// mounted: `/var/lib/<directory>`.
    pub path: &'static str,
    /// The dataset it is kept in, below the state pool's root: a name with
    /// a hyphen, which no dataset a configuration declares can have.
    pub dataset: &'static str,
    /// The unit that keeps state there, which names it in
    /// `StateDirectory=` -- or, ending in `@`, what the name of each of the
    /// units that do begins with: one for each network Kea serves. None for
    /// the service manager's own, which systemd writes itself and no unit
    /// names.
    pub unit: Option<&'static str>,
    /// The units that keep state there beside it, under the same account
    /// and in the same words: the same program's, each with its own files
    /// in the place.
    pub beside: &'static [&'static str],
    /// Who it belongs to, as the unit's `User=` gives it.
    pub user: &'static str,
    /// Its group, as the unit's `Group=` -- or the user's own -- gives it.
    pub group: &'static str,
    /// Its mode, as the unit's `StateDirectoryMode=` makes it: systemd's
    /// own 0755 where the unit says none.
    pub mode: u32,
    /// The room its dataset keeps of its own (Q-287), in bytes: at least
    /// [`room`] for its writers.
    pub reservation: u64,
    /// How many write in it at once, each making and writing its files:
    /// what its room is held to ([`room`]).
    pub writers: u64,
    /// What of the service's own it holds that a reboot must not lose, as
    /// a command prints it -- a line each: what it is, the moment, in
    /// seconds since 1970, until which it has to be there, and, where it
    /// occupies what only one may hold, what that is -- which the place's
    /// reboot claim holds to what it printed before the reboot: each still
    /// there, and nothing else in what it occupies; none where the place's
    /// own outliving is what the claim asks.
    pub content: Option<&'static str>,
    /// What is kept there, in a few words.
    pub holds: &'static str,
    /// What is lost with it at a start, where it is in memory, and what
    /// that costs.
    pub lost: &'static str,
    /// How its unit reaches it.
    pub reach: Reach,
    /// What losing it costs: whether the build is held for it.
    pub loss: Loss,
}

impl Place {
    /// The directory under `/var/lib`, as the unit's `StateDirectory=`
    /// names it, or as its `ReadWritePaths=` names it below `/var/lib`.
    #[must_use]
    pub fn directory(&self) -> &'static str {
        self.path.strip_prefix("/var/lib/").unwrap_or(self.path)
    }

    /// Whether the unit file `file` is one that keeps state there: the
    /// unit's own or one [`Self::beside`] it, or -- for a unit named up to
    /// its `@` -- one of its instances'.
    #[must_use]
    pub fn kept_by(&self, file: &str) -> bool {
        self.beside.contains(&file)
            || self.unit.is_some_and(|unit| {
                file == unit
                    || (unit.ends_with('@')
                        && file.starts_with(unit)
                        && file.len() > unit.len() + ".service".len()
                        && file.ends_with(".service"))
            })
    }
}

/// Kea's lease files, as the shell finds them: each network's Kea keeps
/// one open and appends every lease to it (decision 0086).
pub const KEA_LEASES: &str = "/var/lib/kea/kea-leases4-*.csv";

/// The room a place keeps for `writers` writing in it at once, in bytes:
/// what OpenZFS 2.4.5 (the pools' own, `atomos_modules::zfs::VERSION`) may
/// charge each a file made and written on a full pool, where the place's
/// reservation is all there is, rounded up to a power of two. OpenZFS charges
/// a write its worst case, not its size. Every buffer dirtied counts until
/// its transaction group is synced, at its size times `spa_asize_inflation`,
/// 24 (`dmu_objset_willuse_space`, `spa_get_worst_case_asize`), in each of
/// the three groups that may be in flight at once (open, quiescing, syncing:
/// `TXG_CONCURRENT_STATES`); and each transaction reserves its holds times
/// 24 again (`dmu_tx_try_assign`). What passes the reservation is asked of
/// the parent (`dsl_dir_tempreserve_impl`, `parent_delta`), and the parent of
/// a full pool has nothing to give. A file made dirties a new dnode's block
/// (16 KiB, `DNODE_BLOCK_SHIFT`), the meta-dnode's five indirect blocks of
/// 128 KiB (`DN_MAX_INDBLKSHIFT`; six levels address 2^48 objects,
/// `dmu_objset_create_impl`) and its directory's micro-ZAP block, at most
/// 128 KiB: 784 KiB in each group. Its transaction holds two ZAPs -- its
/// directory and the attributes' layouts --, each counted at the micro-ZAP's
/// most and a dnode (`dmu_tx_hold_zap_impl`), and two bonus buffers of a
/// dnode each: 258 KiB for each writer. Measured: with the pool filled from
/// above, places of 16 MiB refused the write after the make (`ENOSPC`, `zfs`
/// saying 16.4 MB of them available), and places of 64 MiB took it
/// (`exhaustion:disk_fill`'s probe on a keeper's pool, QEMU, 2026-12-24).
#[must_use]
pub const fn room(writers: u64) -> u64 {
    use atomos_journal::room::{HELD, INFLATION, MADE};
    const GROUPS: u64 = 3;
    (INFLATION * (GROUPS * MADE + writers * HELD)).next_power_of_two()
}

/// The least room a place keeps, in bytes: [`room`] for one writer at a
/// time, 64 MiB. No place is given less than its writers' room: checked as
/// the crate is built.
pub const LEAST_ROOM: u64 = room(1);

/// Kea's leases (decision 0047, Q-091): RFC 2131 has a server keep its
/// leases in permanent storage -- "a database of allocated addresses and
/// leases in local permanent storage" (section 4, its opening), the binding
/// committed "to persistent storage" before the server acknowledges it
/// (section 3.1, step 4).
pub const LEASES: Place = Place {
    keeper: Keeper::Leases,
    path: "/var/lib/kea",
    dataset: "atomos-kea",
    unit: Some("atomos-kea@"),
    beside: &[],
    user: "_kea",
    group: "_kea",
    // Each network's Kea says `StateDirectoryMode=0750` (decision 0086).
    mode: 0o750,
    // A lease is a line of its file, and the file's cleanup writes it once
    // more beside itself: thousands of leases are a few MiB -- the least
    // room a place keeps.
    reservation: LEAST_ROOM,
    // Writers at once: Kea, one for each network it hands addresses out on,
    // each writing its file and the copy its cleanup makes beside it and
    // renames -- at least one, the machine's count its room's
    // (`Config::writers`).
    writers: 1,
    // Every lease Kea wrote, by its address and the card it was handed to,
    // joined by a slash, with the moment it expires while it is held, and
    // nought once it is not, and the address it occupies -- the columns of
    // Kea 2.6's memfile `address`, `hwaddr`, `valid_lifetime`, `expire` and
    // `state`. Each network's file is a log, read as Kea reads it back at
    // its start (`Memfile_LeaseMgr::loadLeasesFromFiles`): the older lines
    // its hourly cleanup holds -- its finished result, `.completed`, or
    // else its last result, `.2`, and then the copy it is cleaning, `.1` --
    // then the file itself, each header passed over, the last line of a
    // lease being the lease. A renewal appends the lease anew; a release
    // or a reclamation appends it with no lifetime left or in another state
    // than handed out (0), so a lease given back counts as written, never
    // as one still to be there. None where no Kea has written one yet.
    content: Some(
        "for leases in /var/lib/kea/kea-leases4-*.csv; do if [ -e \"$leases.completed\" ]; then \
         cat \"$leases.completed\"; else cat \"$leases.2\" \"$leases.1\"; fi; cat \"$leases\"; \
         done 2>/dev/null | awk -F, '$1 != \"address\" { lease = $1 \"/\" $2; \
         held[lease] = $4 > 0 && $10 == 0 ? $5 : 0; at[lease] = $1 } \
         END { for (lease in held) print lease, held[lease], at[lease] }'",
    ),
    holds: "Kea's leases",
    lost: "every lease Kea handed out, so that it may hand an address a client still holds to \
           another: Kea, as atomos configures it, probes no address before it offers it, and the \
           two may use one address until its holder next renews -- up to six hours after the \
           reboot, half the lease of twelve hours, as read from the configuration rather than \
           measured; RFC 2131 has a server keep its leases in permanent storage, section 4 and \
           section 3.1, step 4",
    reach: Reach::Required,
    loss: Loss::Holding,
};

/// The threat feeds' zones and lists and what the fetcher knows of each
/// (decisions 0089 and 0092): a version believed for days before a start
/// is refused, or dropped, from at once after it, rather than once a fetch
/// succeeds -- the resolver's zones, and the lists the firewall's sets are
/// loaded from.
pub const FEEDS: Place = Place {
    keeper: Keeper::Feeds,
    path: "/var/lib/atomos-feeds",
    dataset: "atomos-feeds",
    unit: Some("atomos-feeds.service"),
    beside: &[],
    user: crate::threats::ACCOUNT,
    group: crate::threats::ACCOUNT,
    mode: 0o755,
    // The heaviest feed is 64 MiB fetched and a few MiB as a zone, each
    // zone written beside itself and renamed.
    reservation: 128 << 20,
    // Writers at once: one, the fetcher, one feed after another.
    writers: 1,
    // Each feed's zone the resolver loads, not empty -- to be there for as
    // long as the machine runs, a moment no clock reaches: a fetch writes a
    // zone beside itself and renames it, so its name stays.
    content: Some(
        "find /var/lib/atomos-feeds -maxdepth 1 -name '*.rpz' -size +0 \
         -printf '%p 9999999999\\n'",
    ),
    holds: "the threat feeds' zones and lists and what the fetcher knows of each",
    lost: "every threat feed's zone and list, so that the resolver refuses nothing a feed lists, \
           and the firewall drops nothing a list names, from the start until a fetch succeeds \
           -- and nothing while a feed's server is unreachable or limits its rate",
    reach: Reach::Required,
    loss: Loss::Holding,
};

/// The journal shipper's cursor (roadmap M7.5): how far each of journald's
/// files was shipped to the project's telemetry receiver -- and, beside it,
/// the security events' shipper's to the project's security receiver
/// (roadmap M7.55), a file of its own. It shares the journal's fate -- kept
/// on the pool the journal is kept on, so that a start ships on from where
/// the last left off, rather than everything the pool keeps again.
pub const CURSOR: Place = Place {
    keeper: Keeper::Shipper,
    path: "/var/lib/atomos-node",
    dataset: crate::schema::telemetry::STATE,
    unit: Some(crate::schema::telemetry::UNIT),
    beside: &[crate::schema::telemetry::SECURITY_UNIT],
    // An account of its own, named as its directory is, as the fetcher's
    // is: what it keeps outlives each run, and a user of the moment would
    // leave it to whoever is given its uid next (§12b).
    user: crate::schema::telemetry::STATE,
    group: crate::schema::telemetry::STATE,
    // systemd's own mode for a state directory: the unit says none, and
    // the cursor's file is the shipper's alone by its umask.
    mode: 0o755,
    // A line for each of journald's files: a few KiB, written beside
    // itself and renamed -- the least room a place keeps.
    reservation: LEAST_ROOM,
    // Writers at once: one, the shipper.
    writers: 1,
    // The cursor moves with every batch shipped: the place's own outliving
    // is what the claim asks.
    content: None,
    holds: "the journal shippers' cursors",
    lost: "how far each of the journal's files was shipped, which the journal it shares its fate \
           with outlives: every start ships the whole journal the pool keeps again, so that each \
           receiver holds every entry many times over",
    reach: Reach::Required,
    loss: Loss::Holding,
};

/// The last time the time service knew the clock synchronised (decision
/// 0207), in systemd-timesyncd's place and format: what its next start
/// raises the clock to, forward alone, where the real-time clock lost the
/// time -- a dead battery, a board with none. Kept on every machine with a
/// pool, and never waited for ([`Reach::Optional`]).
pub const CLOCK: Place = Place {
    keeper: Keeper::Clock,
    path: crate::schema::time::SAVED_TIME,
    dataset: "atomos-timesync",
    unit: Some(crate::schema::time::SYNCHRONISER_UNIT),
    beside: &[],
    user: crate::schema::time::ACCOUNT,
    group: crate::schema::time::ACCOUNT,
    // As the image carries it, the synchronising account's: systemd's own
    // mode for a state directory.
    mode: 0o755,
    // One empty file, beside the witness of the place's claim: the least
    // room a place keeps.
    reservation: LEAST_ROOM,
    // Writers at once: one, the synchronising process.
    writers: 1,
    // The file's own moment moves at every save: the place's own outliving
    // is what the claim asks.
    content: None,
    holds: "the last time the clock was known synchronised",
    lost: "the last time the clock was known synchronised, so that a machine whose real-time \
           clock lost the time starts at its image's date until a time server answers, rather \
           than at the time it last knew -- which leaves nobody unprotected: the time service \
           sets the clock from servers that prove who they are either way",
    reach: Reach::Optional,
    loss: Loss::Upkeep,
};

/// systemd's records of when each persistent calendar timer last fired
/// (roadmap M24.61): a file `stamp-<timer>` each, whose time is the
/// moment, which systemd reads as it starts the timer, and touches as it
/// fires it. A timer that finds its moment passed since then fires once,
/// soon after the machine starts -- never once for each moment missed --
/// under its own random delay (systemd.timer(5), `Persistent=`); one that
/// finds no record waits for its next moment. systemd orders and requires
/// every persistent timer after the mounts that hold
/// `/var/lib/systemd/timers` (its `RequiresMountsFor=`), so no timer reads
/// the directory before its dataset is there -- and none starts where the
/// pool did not import, as no service whose place is on it does (decision
/// 0094).
pub const TIMERS: Place = Place {
    keeper: Keeper::Timers,
    path: "/var/lib/systemd/timers",
    dataset: "atomos-timers",
    unit: None,
    beside: &[],
    // systemd's own, as it makes the directory: PID 1 writes it as root.
    user: "root",
    group: "root",
    mode: 0o755,
    // An empty file for each timer, its time the record: a few KiB of
    // metadata -- the least room a place keeps.
    reservation: LEAST_ROOM,
    // Writers at once: one, PID 1, a timer's record at a time.
    writers: 1,
    // A record is touched again at every run, and made again by a timer
    // that finds none: the place's own outliving is what the claim asks.
    content: None,
    holds: "the timers' records",
    lost: "when each timer last fired, so that a run missed while the machine was off or \
           restarting is not made up -- a machine off at a timer's moment, or started again more \
           often than its period, never runs it",
    reach: Reach::Required,
    loss: Loss::Upkeep,
};

/// BlueZ's bonds (roadmap M22.20): the keys each paired device and the
/// machine agreed when a person paired them -- the link keys, the long-term
/// keys and the identity resolving keys -- and the machine's own identity
/// resolving key, by which a paired device knows it behind its private
/// address. Lost, every headset, keyboard and mouse is a stranger at the
/// next start: each must be paired again, in whatever place its person is,
/// and a device that still holds the old keys is refused as one whose
/// pairing was lost.
pub const BONDS: Place = Place {
    keeper: Keeper::Bluetooth,
    path: "/var/lib/bluetooth",
    dataset: "atomos-bluetooth",
    unit: Some("bluetooth.service"),
    beside: &[],
    // bluetoothd runs as a user of its own, whose bonds they are.
    user: crate::schema::hardware::BLUETOOTH_ACCOUNT,
    group: crate::schema::hardware::BLUETOOTH_ACCOUNT,
    // Debian's unit says `StateDirectoryMode=0700`: the keys are its
    // user's alone.
    mode: 0o700,
    // A directory a controller, a file or two a paired device: a few KiB
    // for a person's devices -- the least room a place keeps.
    reservation: LEAST_ROOM,
    // Writers at once: one, bluetoothd.
    writers: 1,
    // Each paired device's record, which holds its keys -- to be there for
    // as long as the machine runs, a moment no clock reaches: bluetoothd
    // writes a record beside itself and renames it, so its name stays.
    content: Some(
        "find /var/lib/bluetooth -mindepth 3 -maxdepth 3 -name info -printf '%p 9999999999\\n'",
    ),
    holds: "BlueZ's bonds, the keys of every paired device",
    lost: "every pairing, so that each headset, keyboard and mouse must be paired again -- in \
           whatever place its person is, where anybody near may be the one that answers -- \
           and a device that still holds the old keys is refused",
    // Debian's unit names it in `StateDirectory=`: bluetoothd starts on its
    // bonds or not at all.
    reach: Reach::Required,
    // A pairing lost is made again wherever its person is, where anybody
    // near may be the one that answers: somebody left unprotected.
    loss: Loss::Holding,
};

/// The keys of the scanners a person confirmed (decision 0224): the one
/// file the scan service keeps, `keys` in its directory, a line a scanner
/// -- its id and its key's fingerprint. Kept, a scanner whose key changed
/// since a person confirmed it is refused as changed across a start,
/// rather than shown again as one nobody confirmed.
pub const SCANNER_KEYS: Place = Place {
    keeper: Keeper::Scans,
    path: "/var/lib/atomos-scand",
    dataset: "atomos-scand",
    unit: Some(crate::schema::desktop::SCAND_UNIT),
    beside: &[],
    // The scan service's own account, named as its directory is, as the
    // fetcher's is: what it keeps outlives each run (section 12b).
    user: "atomos-scand",
    group: "atomos-scand",
    // systemd's own mode for a state directory: the unit says none, and
    // the keys' file is the service's alone by its umask.
    mode: 0o755,
    // A line for each scanner, at most 1024 of an id of 128 characters and
    // a SHA-256 fingerprint -- under 200 KiB, written beside itself and
    // renamed: the least room a place keeps.
    reservation: LEAST_ROOM,
    // Writers at once: one, the scan service.
    writers: 1,
    // A key is confirmed and changed at a person's word, and has no moment
    // until which it is to be there: the place's own outliving is what the
    // claim asks.
    content: None,
    holds: "the keys of the scanners a person confirmed",
    lost: "the key a person confirmed for each scanner, so that a scanner whose key changed \
           since is no longer refused as changed after a start but shown as one nobody \
           confirmed, and a person is asked to confirm every scanner again at every start -- \
           and learns to confirm whatever key is shown, a changed one among them",
    // Its unit names it in `StateDirectory=`: the scan service starts on
    // the keys a person confirmed or not at all.
    reach: Reach::Required,
    // A key confirmed again at every start is confirmed whatever it is:
    // somebody left unprotected.
    loss: Loss::Holding,
};

/// The readings of the machine's own metrics the receiver has not taken
/// (roadmap M7.2, Q-366's buffer on disk): they share the journal's fate,
/// as the cursor does -- kept on the pool the journal is kept on, so that
/// a start while the receiver is away ships what was read before it.
pub const BUFFER: Place = Place {
    keeper: Keeper::Metrics,
    path: "/var/lib/atomos-node-metrics",
    dataset: crate::schema::telemetry::METRICS_STATE,
    unit: Some(crate::schema::telemetry::METRICS_UNIT),
    beside: &[],
    // The journal shipper's account, which both of the agent's units run
    // as.
    user: crate::schema::telemetry::STATE,
    group: crate::schema::telemetry::STATE,
    mode: 0o755,
    // The buffer's bound, 64 MiB (`atomos_node::buffer::BOUND`), and the
    // reading written beside it before the oldest goes.
    reservation: 80 << 20,
    // Writers at once: one, the shipper of the metrics.
    writers: 1,
    content: None,
    holds: "the machine's own metrics the receiver has not taken",
    lost: "the readings of the machine's own metrics the receiver had not taken before the \
           start, so that the history of the brake's and the firewall's sets' figures has a \
           gap where the receiver was away",
    reach: Reach::Required,
    // A gap in the history of the machine's own figures, nobody left
    // unprotected: kept only where the journal is, as the cursor is, so
    // never in memory.
    loss: Loss::Upkeep,
};

/// The atomos Network Manager's place (decision 0245, roadmap M21.31): the
/// persons' network profiles, one file each, with what each learnt of its
/// network -- that it takes WPA3's SAE alone, the channels it was last
/// found on. One place for everything the service keeps, which the
/// reconciler's own kept state joins (roadmap M21.3), as what its scheduled
/// renewal learnt of each `PPPoE` line it dials does (roadmap M21.33,
/// Q-588): the provider's deadline, the row of its endings and the week's
/// costs of the line's traffic, one file a network in `renewal/`, mode
/// 0600.
pub const NETWORK: Place = Place {
    keeper: Keeper::NetworkManager,
    path: "/var/lib/atomos-network-manager",
    dataset: "atomos-network-manager",
    unit: Some("atomos-network-manager.service"),
    beside: &[],
    // The service's account of its own (decision 0290), as its unit's
    // `User=` names it.
    user: "atomos-network",
    group: "atomos-network",
    // The service's alone: everyone's profiles hold their secrets.
    mode: 0o700,
    // At most 256 profiles of a few KiB each and a file of about 20 KiB a
    // line dialled, each written beside itself and renamed: the least room
    // a place keeps.
    reservation: LEAST_ROOM,
    // Writers at once: one, the service.
    writers: 1,
    // A person forgets a profile as they please: the place's own outliving
    // is what the claim asks.
    content: None,
    holds: "the persons' network profiles and what each learnt of its network, and what the \
            scheduled renewal learnt of each PPPoE line: its deadline and its week",
    lost: "every person's network profile and what each learnt -- that its network takes WPA3's \
           SAE alone, so that a twin of it offering less is refused -- and everyone's profiles' \
           secrets: each start joins a twin offering a pre-shared key again, and the persons \
           join their networks anew; and each PPPoE line's deadline and week, learnt again \
           while its provider cuts it when it will",
    reach: Reach::Required,
    // A twin of a network offering less is joined again: somebody left
    // unprotected.
    loss: Loss::Holding,
};

/// Every person's one record on the machine (decision 0316 point 4 as
/// amended 2026-12-30, D-20261230-0108-4): R, sealed under the person's
/// password and the machine's TPM, from which their store key and the key
/// of their files derive, one file a person named by a MAC of their user
/// id, and the machine's naming key beside them -- the login daemon's
/// `atomos_login::store_key::DIRECTORY`. A backup restored onto another
/// machine opens none of it: each needs this TPM. Where it lies in memory
/// -- on a machine without a pool, with the homes -- every sign-in after a
/// start is a person's first on the machine, and a person of Identity's
/// needs Identity in reach (D-20261231-0841-3).
pub const PERSONS: Place = Place {
    keeper: Keeper::Login,
    path: "/var/lib/atomos-persons",
    dataset: "atomos-persons",
    unit: Some("atomos-login.service"),
    beside: &[],
    // The login daemon's own account, as its unit's `User=` will name it
    // once the wiring lays it (roadmap M22.16).
    user: "atomos-login",
    group: "atomos-login",
    // The daemon's alone: no person reads another's record, nor their own.
    mode: 0o700,
    // A record of under 3 KiB a person and the naming key, each written
    // beside itself and renamed: the least room a place keeps.
    reservation: LEAST_ROOM,
    // Writers at once: one, the login daemon.
    writers: 1,
    // A record is made at a person's first login and has no moment until
    // which it is to be there: the place's own outliving is what the claim
    // asks.
    content: None,
    holds: "every person's one record on the machine, which their store key and the key of \
            their files derive from, and the machine's naming key",
    lost: "every person's record, so that every sign-in after a start is a person's first on \
           the machine and makes a new one: a person of Identity signs in only while Identity \
           is in reach, and their store's passwords and keys and their files stay locked until \
           their recovery code opens them -- every person's secrets out of reach at every \
           start",
    // Its unit names it in `StateDirectory=`: the login daemon opens a
    // person's store on their record or not at all.
    reach: Reach::Required,
    // Every person's store locked at every start: everybody left
    // unprotected.
    loss: Loss::Holding,
};

/// The sites' agreement member's state (decision 0081 as amended
/// 2026-12-31, roadmap M5.30): etcd's data -- the group's log, its voter
/// set and what it holds -- and, beside them, the record of the TPM count
/// they are anchored at (`atomos_node::sites::anchor`), in one dataset of
/// the machine's own pool, so that a copy of the one is a copy of the
/// other. Never a k3s's: a dataset of its own, beside the cluster's.
pub const SITES_MEMBER: Place = Place {
    keeper: Keeper::SitesMember,
    path: crate::project::sitesgroup::MEMBER_DATA,
    dataset: "atomos-sites-member",
    unit: Some(crate::project::sitesgroup::MEMBER_UNIT),
    beside: &[],
    user: crate::project::sitesgroup::MEMBER_ACCOUNT,
    group: crate::project::sitesgroup::MEMBER_ACCOUNT,
    // systemd's own mode for a state directory: the unit says none, and
    // etcd makes its data directory below it 0700 itself.
    mode: 0o755,
    // etcd's write-ahead log is cut into files of 64 MiB it makes whole
    // before it writes them, and five are kept; its database a few MiB for
    // the group's closed list (the brief's list: the register's acts, the
    // voter set, the writers' records, the claims): a GiB, as the
    // cluster's etcd keeps (`project::CLUSTER_RESERVATION`).
    reservation: 1 << 30,
    // Writers at once: one, etcd -- the anchor writes its record before
    // etcd starts.
    writers: 1,
    // The log moves with every write: the place's own outliving is what
    // the claim asks.
    content: None,
    holds: "the sites' agreement member's log and its anchor's record",
    lost: "the member's log and what it voted on: refused at its next start, its state behind \
           its TPM counter, until it is readmitted -- its site votes in the group no more",
    reach: Reach::Required,
    loss: Loss::Holding,
};

/// The login daemon's attempts (decision 0270; D-20261230-0939 as amended
/// 2026-12-31, a place of its own by the coordinator's word on coretech-r121
/// B-1): every account's failed sign-ins, `attempts`, and every account's
/// line of tries at the TPM with the ledger of the failures it put into the
/// TPM's count, `offline` (`atomos_login::offline::OFFLINE`), each a line
/// an account in a file the daemon's alone, mode 0600 by its writer. Kept,
/// so that no start of the machine gives an account its waits or its share
/// back -- at the TPM, whose count no start resets, the five tries the
/// share allows would come back at each start. Readable, and so never
/// beside the persons' records ([`PERSONS`]), which hold sealed secrets
/// alone (D-20261230-0026-2). An older copy of it put back buys nothing
/// past the TPM's own count (docs/desktop/login.md).
pub const ATTEMPTS: Place = Place {
    keeper: Keeper::Login,
    path: "/var/lib/atomos-login",
    dataset: "atomos-login",
    unit: Some("atomos-login.service"),
    beside: &[],
    // The login daemon's own account, as its unit's `User=` will name it
    // once the wiring lays it (roadmap M22.16).
    user: "atomos-login",
    group: "atomos-login",
    // The daemon's alone: who failed to sign in, and when, is nobody
    // else's to read.
    mode: 0o700,
    // Two files of a line an account, each written beside itself and
    // renamed: the least room a place keeps.
    reservation: LEAST_ROOM,
    // Writers at once: one, the login daemon.
    writers: 1,
    // A wait is earned by wrong passwords and has no moment until which it
    // is to be there: the place's own outliving is what the claim asks.
    content: None,
    holds: "every account's failed sign-ins and its line of tries at the TPM, and the waits they \
            earned",
    lost: "every account's waits after its wrong passwords, so that each start of the machine \
           gives every account its five free tries again -- at the TPM too, whose count no start \
           resets, so that starts between them bring one person's wrong tries to the machine's \
           gate, where every person's passwords and keys stay locked; a file that cannot be read \
           makes every account wait the longest wait, an hour",
    // Its unit names it in `StateDirectory=`: the login daemon counts every
    // attempt or makes none.
    reach: Reach::Required,
    // A start that forgets the waits hands every account its free tries
    // again: somebody left unprotected.
    loss: Loss::Holding,
};

/// The machine's table of standing (decision 0415 item 6, amended
/// 2026-12-31; the coordinator's ruling 1 (a) on 47-registeranswer's
/// review): the one table every reader of standing reads, in a directory
/// of its own that its writer alone writes (the coordinator's ruling of
/// 2026-12-29 23:52) -- `atomos_revocation::standing::DIRECTORY`. Kept, an
/// image fallen back to, carrying the table it was built with, never lifts
/// what a later table withdrew, and the last good table outlives a start.
pub const STANDING: Place = Place {
    keeper: Keeper::Standing,
    path: "/var/lib/atomos/standing",
    dataset: "atomos-standing",
    unit: Some(crate::schema::update::STANDING),
    beside: &[],
    // The updater's install runs as root, as every unit of the updater
    // that writes; the table is everyone's to read.
    user: "root",
    group: "root",
    mode: 0o755,
    // One table, a few MiB at a project's million subjects, written beside
    // itself and renamed: the least room a place keeps.
    reservation: LEAST_ROOM,
    // Writers at once: one, the install at a start.
    writers: 1,
    // The table's own outliving is what the claim asks.
    content: None,
    holds: "the table of standing",
    lost: "the table of standing a later version installed, so that a start of an image fallen \
           back to answers with the earlier table it carries, and a key the later table locked \
           -- a revoked device's, a suspended administrator's -- stands again",
    // Reached without its mount required: a pool that did not import must
    // not keep the image's own table from being installed, which the brake
    // judges every version by.
    reach: Reach::Optional,
    // A withdrawn key standing again: somebody left unprotected.
    loss: Loss::Holding,
};

/// Every place of the model, in the order a machine's are said.
pub const PLACES: [Place; 13] = [
    LEASES,
    FEEDS,
    CURSOR,
    CLOCK,
    BONDS,
    SCANNER_KEYS,
    TIMERS,
    BUFFER,
    NETWORK,
    PERSONS,
    SITES_MEMBER,
    ATTEMPTS,
    STANDING,
];

// No place keeps less than its writers' room: refused as the crate is
// built.
const _: () = {
    let mut index = 0;
    while index < PLACES.len() {
        assert!(PLACES[index].reservation >= room(PLACES[index].writers));
        index += 1;
    }
};

/// A state directory that is not a place of the model, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unkept {
    /// The directory under `/var/lib`, as the unit's `StateDirectory=`
    /// names it.
    pub directory: &'static str,
    /// Why.
    pub because: &'static str,
}

/// Every state directory kept nowhere, made again by its service at every
/// start or run by no image, with why.
pub const REBUILT: [Unkept; 11] = [
    Unkept {
        directory: crate::expectations::NAMING,
        because: "what it told the resolver, which the resolver forgets at its own every start \
                  and is told again from Kea's leases",
    },
    Unkept {
        directory: "systemd/backlight",
        because: "a screen's brightness, which every start leaves as the firmware sets it",
    },
    Unkept {
        directory: "systemd/rfkill",
        because: "whether a radio was switched off by hand, which no configuration says and \
                  every start leaves as the firmware has it",
    },
    Unkept {
        directory: "systemd/linger",
        because: "which accounts' managers outlive their logins: none an image makes",
    },
    Unkept {
        directory: "systemd/network",
        because: "systemd-networkd's, which no image runs: NetworkManager configures networks \
                  (decision 0032)",
    },
    Unkept {
        directory: "capsules/%i",
        because: "systemd's capsules, which no image runs",
    },
    Unkept {
        directory: "AccountsService",
        because: "a desktop's account pictures and languages: an image's accounts are its \
                  configuration's",
    },
    Unkept {
        directory: "colord",
        because: "the colour profiles a desktop assigned to devices, which every start assigns \
                  again",
    },
    Unkept {
        directory: "upower",
        because: "a battery's history, which every start begins again",
    },
    Unkept {
        directory: crate::schema::kiosk::STATE,
        because: "the kiosk browser's profile and cache, its HOME, in a file system in memory of \
                  its own (Q-229) on every machine, a pool or none: every start shows the page \
                  from a clean profile, so that nothing a passer-by left in it -- a session, a \
                  cookie, what a form remembered -- outlives the start, and what the page needs \
                  it fetches from its origin again",
    },
    Unkept {
        directory: "systemd/pstore",
        because: "nothing: systemd-pstore writes each crash record it takes out of the \
                  firmware's store into the journal, and keeps no copy here (decision 0250) -- \
                  the record is where the journal is: on the machine's pool, and shipped where \
                  the journal is shipped",
    },
];

/// Every state directory a module keeps in a dataset of its own, declared
/// with it, and why it is no place of this model.
pub const OWN_DATASETS: [Unkept; 1] = [Unkept {
    directory: "postgresql",
    because: "PostgreSQL's databases, in a dataset of their own on the pool PostgreSQL's \
              module names, with the pool's key (Q-141)",
}];

/// Every state directory that is lost at every start and should not be: a
/// gap named, to be closed by the design that keeps state a service needs
/// before the pool is imported (decision 0094, "What is left"), or by a
/// place of this model. Each is named here so that the manual and the
/// decision say them all: each written by its program without a
/// `StateDirectory=`, which the audit cannot see -- the power service's in
/// the directory its image carries, as the clock's is.
pub const GAPS: [Unkept; 4] = [
    Unkept {
        directory: "NetworkManager",
        because: "NetworkManager's secret key, from which it derives stable addresses, and its \
                  leases: a machine's IPv6 addresses change with every start",
    },
    Unkept {
        directory: "systemd/random-seed",
        because: "the seed systemd credits the kernel's entropy pool with early: a start begins \
                  with what the firmware and the hardware give",
    },
    Unkept {
        directory: "systemd/credential.secret",
        because: "the host key systemd encrypts credentials with: a credential sealed to the \
                  host alone opens on the start that sealed it",
    },
    Unkept {
        directory: "atomos-power",
        because: "the power profile a person chose (decision 0202): a start without it writes \
                  balanced's row, and a person chooses again, until it is a place of this \
                  model, kept where the machine has a pool",
    },
];

/// The mark a unit of a service the operator declares (`services:`) carries,
/// naming the service, which systemd reads past: its state directory,
/// `/var/lib/<name>`, is the service's own and of no package's, which the
/// state model cannot list by name ([`OPERATORS`]).
pub const OPERATOR_SERVICE: &str = "X-AtomosOperatorService";

/// The state directory of a service the project declares, `/var/lib/<name>`
/// beside a unit `<name>.service` that says so ([`OPERATOR_SERVICE`]): a
/// dataset of its own named by it on the pool that holds the machine's
/// state, as a module keeps one ([`OWN_DATASETS`]) -- in memory and lost at
/// every start where the machine has no pool, which its build says among
/// its decisions (M3.22, docs/modules/services.md).
pub const OPERATORS: Unkept = Unkept {
    directory: "<name>",
    because: "what a service the project declares writes into its state directory: a dataset \
              named by it on the pool that holds the machine's state, where it has one; in \
              memory and lost at every start where it has none",
};

/// Where a start of the machine writes beside the image, the root's
/// writable layer being what it writes into (STD-STRUCT-27: a start writes
/// nothing else, a first start no more than any): everything below `/var`
/// -- this model's places, kept or in memory, and what the running machine
/// makes again -- and the paths of [`BESIDE_VAR`]. The claim
/// `state:written_where_declared` holds every path a start wrote to them.
pub const WRITTEN: &str = "/var";

/// A path a start of the machine writes outside [`WRITTEN`]: who writes it,
/// and why it cannot be written anywhere else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    /// The path, absolute: a file, or a directory and everything below it.
    pub path: &'static str,
    /// What writes it.
    pub by: &'static str,
    /// Why there, at every start.
    pub because: &'static str,
}

/// What a start writes outside [`WRITTEN`]: the machine's identity, which
/// the programs that read it read from `/etc` alone, laid there by
/// `atomos-init` before systemd starts, from where the machine keeps it --
/// its ESP -- and its host ID, by a unit of its own before any pool; the
/// account databases' lock, whose place the C library and
/// systemd fix; and a cluster member's link to its kubeconfig, which k3s
/// makes at its default place. Nothing else: what a start's programs make --
/// the SSH host key, the connection table's size and thresholds, a cluster
/// member's kubeconfig -- they write under `/run` (STD-STRUCT-27; roadmap
/// M15.125).
pub const BESIDE_VAR: [Written; 6] = [
    Written {
        path: "/etc/machine-id",
        by: "atomos-init",
        because: "the machine's identifier, kept on its ESP and laid where systemd and every \
                  program reads it, machine-id(5), before systemd starts",
    },
    Written {
        path: "/etc/hostid",
        by: "atomos-zfs-hostid.service",
        because: "the host identifier ZFS marks its pools with, derived from the machine's \
                  identifier before a pool is created or imported (decision 0054)",
    },
    Written {
        path: "/etc/hostname",
        by: "atomos-init",
        because: "a class's device named from its identifier, the class's name filled with its \
                  digits, before systemd reads it (Q-273)",
    },
    Written {
        path: "/etc/hosts",
        by: "atomos-init",
        because: "the same name of a class's device, on the hosts file's line of its own \
                  (Q-273)",
    },
    Written {
        path: "/etc/.pwd.lock",
        by: "systemd (PID 1)",
        because: "the account databases' lock, lckpwdf(3)'s place, which PID 1 takes as it makes \
                  the account of a unit with DynamicUser= -- the image's own empty file opened \
                  for writing, so copied into the writable layer, and nothing written into it \
                  (measured 2026-12-27, standardsartefacts2)",
    },
    Written {
        path: "/etc/rancher/k3s/k3s.yaml",
        by: "k3s (a cluster's member)",
        because: "a link to the administrator's kubeconfig, which k3s writes under /run \
                  (`write-kubeconfig`): k3s v1.37.4+k3s1 links its default place to the \
                  kubeconfig it is told to write at every start, with no setting to leave it \
                  (pkg/server/server.go, writeKubeConfig; measured on a cluster's member, \
                  2026-12-28); a setting of k3s's that leaves the link out would end this row \
                  (the coordinator's ruling of 2026-12-28: kept as declared)",
    },
];

/// The class of the state directory `directory` that the unit `unit` --
/// its file's name -- names, `marked` what the unit says as
/// [`OPERATOR_SERVICE`]: as [`class`] has it, or a dataset of its own
/// ([`OPERATORS`]) where the unit is a service the project declares and the
/// directory its own name or one below it -- where what its program makes
/// outside it is kept (D-26), in the same dataset. None for one this model
/// does not know.
#[must_use]
pub fn class_in(unit: &str, marked: Option<&str>, directory: &str) -> Option<Class> {
    class(directory).or_else(|| {
        let name = directory.split(':').next().unwrap_or(directory);
        let own = name.split('/').next().unwrap_or(name);
        (marked == Some(own) && unit.strip_suffix(".service") == Some(own))
            .then_some(Class::OwnDataset(&OPERATORS))
    })
}

/// What becomes of a state directory a unit names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Kept where the machine has a pool.
    Kept(&'static Place),
    /// Kept nowhere: made again at every start, or run by no image.
    Rebuilt(&'static Unkept),
    /// Kept in a dataset a module declares of its own.
    OwnDataset(&'static Unkept),
    /// Lost at every start, a gap named.
    Gap(&'static Unkept),
}

/// The class of the state directory `directory`, as a unit's
/// `StateDirectory=` names it -- `name:link` naming its link as well, which
/// is the name's; none for one this model does not know, which an image may
/// not carry.
#[must_use]
pub fn class(directory: &str) -> Option<Class> {
    let name = directory.split(':').next().unwrap_or(directory);
    let named = |list: &'static [Unkept]| list.iter().find(|one| one.directory == name);
    PLACES
        .iter()
        .find(|place| place.directory() == name)
        .map(Class::Kept)
        .or_else(|| named(&REBUILT).map(Class::Rebuilt))
        .or_else(|| named(&OWN_DATASETS).map(Class::OwnDataset))
        .or_else(|| named(&GAPS).map(Class::Gap))
}

/// The share of the memory, in percent, the root's writable layer may take:
/// what the image's kernel command line gives as `atomos.upper_size`
/// (`atomos-engine`'s `deliver`, Q-229, measurement 0052), and what the
/// claim `memory:upper` holds the running machine to. Everything a machine
/// without a pool writes shares it: its places, and its people's homes.
pub const UPPER_SHARE: u8 = 50;

/// A person's home a machine keeps ([`Config::homes`]): no [`Place`] -- no
/// fixed `/var/lib` path, no unit names it, and on a pool it lies in a
/// dataset of the pool at the home or above it (D-20261229-1348: "a
/// person's home therefore lies on a pool, never on a plain mount"), none
/// of this model's. Its loss is always what a pool is declared for
/// ([`Loss::Holding`]): everything its person saved, which no image makes
/// again. Where the machine has no pool, it lies in the writable layer, in
/// memory, and `state-in-memory` names it among what holds the build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Home<'c> {
    /// The person's account, as `users` declares it.
    pub account: &'c str,
    /// Where it is: the account's home ([`crate::schema::User::home`]).
    pub path: String,
}

impl Home<'_> {
    /// What it holds, by its account, as the warning's facts name it.
    #[must_use]
    pub fn holds(&self) -> String {
        format!("the home of {}", self.account)
    }

    /// What is lost with it at every start, where it is in memory, and
    /// what it is held to meanwhile.
    #[must_use]
    pub fn lost(&self) -> String {
        format!(
            "everything {} saves in {}, from files to settings and the browser's profile, lost at \
             every start and meanwhile sharing the writable layer's {UPPER_SHARE}% of the memory \
             (`atomos.upper_size`) with everything else the machine writes",
            self.account, self.path
        )
    }
}

/// The homes `homes` names, in words, by their accounts: "the home of ada",
/// "the homes of ada and ben", "the homes of ada, ben and cleo". Empty for
/// none.
#[must_use]
pub fn named(homes: &[Home<'_>]) -> String {
    let accounts: Vec<&str> = homes.iter().map(|home| home.account).collect();
    match accounts.as_slice() {
        [] => String::new(),
        [one] => format!("the home of {one}"),
        [first @ .., last] => format!("the homes of {} and {last}", first.join(", ")),
    }
}

impl Config {
    /// The homes this machine keeps for its people: each person of
    /// `desktop.users`, at their home ([`Home`]), in the order the desktop
    /// names them; none on a machine without a desktop. An account that
    /// logs in to a machine without one -- an administrator's on a router
    /// or a server -- is not among them: its home begins anew at every
    /// start too, which the build's persistence decision says of all that
    /// is written, and holds no build.
    #[must_use]
    pub fn homes(&self) -> Vec<Home<'_>> {
        self.desktop
            .iter()
            .flat_map(|desktop| &desktop.value.users)
            .filter_map(|named| {
                self.users
                    .iter()
                    .find(|user| user.name.value == named.value)
            })
            .filter_map(|person| {
                person.home().map(|path| Home {
                    account: &person.name.value,
                    path,
                })
            })
            .collect()
    }

    /// Whether a place this machine keeps is one a pool is declared for
    /// ([`Loss::Holding`]): what raises `state-in-memory` on a machine
    /// without a pool -- beside its people's homes ([`Config::homes`]) --
    /// and what makes the state pool one that is mounted on a machine with
    /// one. The timers' records alone are neither.
    #[must_use]
    pub fn keeps_holding_state(&self) -> bool {
        self.state_places()
            .iter()
            .any(|place| place.loss == Loss::Holding)
    }

    /// Whether this machine runs the service `keeper` names, and so keeps
    /// its place.
    #[must_use]
    pub fn keeps(&self, keeper: Keeper) -> bool {
        match keeper {
            Keeper::Leases => self.hands_out_addresses(),
            Keeper::Feeds => crate::threats::of(self).is_some(),
            // The cursor where the journal is kept: in memory, the two are
            // lost together.
            Keeper::Shipper => self.ships_its_journal() && self.journal_pool().is_some(),
            // Where the atomos Network Manager runs: on no machine of this
            // tree -- its account and unit come with the preview that lays
            // it (roadmap M21.3, the units), whose choice of subsystem this
            // arm then reads, and the reconciler's kept state with it.
            // Where the login daemon runs as a unit of its own: on no
            // machine of this tree either -- its unit comes with the wiring
            // that lays it (roadmap M22.16), whose arm here then reads the
            // desktop that carries it, and the persons' records and the
            // attempts with it.
            Keeper::NetworkManager | Keeper::Login => false,
            // The buffer where its shipper runs -- a producer of metrics
            // there -- and the journal is kept: both share its fate.
            Keeper::Metrics => {
                self.keeps(Keeper::Shipper) && !crate::schema::telemetry::providers(self).is_empty()
            }
            // Every machine keeps its clock; and every image runs a
            // persistent calendar timer of atomos's own, the memory
            // controllers' daily check (the health module).
            Keeper::Clock | Keeper::Timers => true,
            Keeper::Bluetooth => self
                .hardware
                .iter()
                .any(|driver| driver.value == crate::schema::hardware::Hardware::Bluetooth),
            // The desktop carries the scan service, as its module installs
            // it, wherever it is declared.
            Keeper::Scans => crate::schema::desktop::scans(self),
            Keeper::SitesMember => self.laid_seat().is_some(),
            // Where its image carries a table and a pool keeps it; on a
            // machine without one the ESP does.
            Keeper::Standing => {
                self.published
                    .as_ref()
                    .is_some_and(|published| published.standing.is_some())
                    && self.state_holder().is_some()
            }
        }
    }

    /// The places this machine's services keep state in.
    #[must_use]
    pub fn state_places(&self) -> Vec<&'static Place> {
        PLACES
            .iter()
            .filter(|place| self.keeps(place.keeper))
            .collect()
    }

    /// The places this machine's services cannot start without
    /// ([`Reach::Required`]): those `state-in-memory` names where a place of
    /// [`Loss::Holding`] raises it -- never the clock's, which nothing waits
    /// for.
    #[must_use]
    pub fn required_places(&self) -> Vec<&'static Place> {
        self.state_places()
            .into_iter()
            .filter(|place| place.reach == Reach::Required)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ATTEMPTS, BUFFER, CLOCK, CURSOR, Class, FEEDS, GAPS, KEA_LEASES, LEASES, Loss, NETWORK,
        OWN_DATASETS, PERSONS, PLACES, REBUILT, Reach, SCANNER_KEYS, STANDING, TIMERS, Unkept,
        class,
    };

    #[test]
    fn every_place_is_a_dataset_of_its_own_mounted_where_its_service_knows_it() {
        assert_eq!(LEASES.directory(), "kea");
        // The fetcher's account's directory, as its unit names it.
        assert_eq!(FEEDS.directory(), crate::threats::ACCOUNT);
        assert_eq!(FEEDS.dataset, crate::threats::ACCOUNT);
        for place in PLACES {
            // A name below the pool's root, with a hyphen no declared
            // dataset has, and of no other place.
            assert!(
                place.dataset.starts_with("atomos-") && !place.dataset.contains('/'),
                "{}",
                place.dataset
            );
            assert_eq!(
                PLACES
                    .iter()
                    .filter(|other| other.dataset == place.dataset)
                    .count(),
                1
            );
        }
        assert!(
            LEASES.content.is_some_and(
                |content| content.starts_with(&format!("for leases in {KEA_LEASES}; "))
            )
        );
        // Kept by each network's Kea, and by nothing else.
        assert!(LEASES.kept_by("atomos-kea@lan.service"));
        assert!(!LEASES.kept_by("atomos-kea@.service"));
        assert!(!LEASES.kept_by("atomos-kea@lan.timer"));
        assert!(!LEASES.kept_by("kea-dhcp4-server.service"));
        assert!(FEEDS.kept_by("atomos-feeds.service"));
        assert!(!FEEDS.kept_by("atomos-feeds@lan.service"));
        assert!(
            FEEDS
                .content
                .is_some_and(|content| content.contains("/var/lib/atomos-feeds -maxdepth 1"))
        );
        // The shipper's directory, as its unit names it, kept by its unit
        // and the security events' beside it alone, as the account of its
        // own name.
        assert_eq!(CURSOR.directory(), crate::schema::telemetry::STATE);
        assert!(CURSOR.kept_by(crate::schema::telemetry::UNIT));
        assert!(CURSOR.kept_by(crate::schema::telemetry::SECURITY_UNIT));
        assert!(!CURSOR.kept_by("atomos-node.service"));
        assert!(!FEEDS.kept_by(crate::schema::telemetry::SECURITY_UNIT));
        assert_eq!(
            (CURSOR.user, CURSOR.group),
            (CURSOR.dataset, CURSOR.dataset)
        );
        // The network manager's directory, as its unit names it, kept by
        // its unit alone, the service's own: its profiles hold secrets.
        assert_eq!(NETWORK.directory(), "atomos-network-manager");
        assert!(NETWORK.kept_by("atomos-network-manager.service"));
        assert!(!NETWORK.kept_by("NetworkManager.service"));
        assert_eq!((NETWORK.mode, NETWORK.content), (0o700, None));
        // The persons' records, the login daemon's alone, where it keeps
        // them (decision 0316 point 4 as amended 2026-12-30).
        assert_eq!(PERSONS.directory(), "atomos-persons");
        assert_eq!(PERSONS.path, "/var/lib/atomos-persons");
        assert!(PERSONS.kept_by("atomos-login.service"));
        assert_eq!((PERSONS.mode, PERSONS.content), (0o700, None));
        // In memory, every sign-in after a start is a first one, which a
        // person of Identity makes only with Identity in reach
        // (D-20261231-0841-3).
        assert!(
            PERSONS.lost.contains(
                "every sign-in after a start is a person's first on the machine and makes a new \
                 one: a person of Identity signs in only while Identity is in reach"
            ),
            "{}",
            PERSONS.lost
        );
        assert_eq!(class("atomos-persons"), Some(Class::Kept(&PERSONS)));
        // The attempts, the login daemon's too, in a place of their own
        // beside the records' (D-20261230-0939 as amended 2026-12-31): kept
        // and required, as the records are.
        assert_eq!(ATTEMPTS.directory(), "atomos-login");
        assert_eq!(ATTEMPTS.dataset, "atomos-login");
        assert!(ATTEMPTS.kept_by("atomos-login.service"));
        assert_eq!(
            (ATTEMPTS.user, ATTEMPTS.mode, ATTEMPTS.content),
            ("atomos-login", 0o700, None)
        );
        assert_eq!(
            (ATTEMPTS.reach, ATTEMPTS.loss),
            (Reach::Required, Loss::Holding)
        );
        assert_eq!(class("atomos-login"), Some(Class::Kept(&ATTEMPTS)));
        // The clock's saved time: systemd-timesyncd's directory, the
        // synchronising account's, reached without its mount required.
        assert_eq!(CLOCK.directory(), "systemd/timesync");
        assert!(CLOCK.kept_by(crate::schema::time::SYNCHRONISER_UNIT));
        assert_eq!((CLOCK.user, CLOCK.group), ("atomos-time", "atomos-time"));
        assert_eq!(CLOCK.reach, Reach::Optional);
        for place in [LEASES, FEEDS, CURSOR, TIMERS] {
            assert_eq!(place.reach, Reach::Required, "{}", place.path);
        }
        // systemd's own records, where systemd.timer(5) says it keeps them,
        // as PID 1 makes the directory: kept by no unit, which names none.
        assert_eq!(TIMERS.directory(), "systemd/timers");
        assert_eq!(
            (TIMERS.user, TIMERS.group, TIMERS.mode),
            ("root", "root", 0o755)
        );
        for file in ["", "systemd-timers.service", "atomos-scrub-data.service"] {
            assert!(!TIMERS.kept_by(file), "{file}");
        }
    }

    #[test]
    fn every_machine_keeps_its_clock_s_saved_time_and_never_requires_it() {
        let config = |blocks: &str, source: &str| {
            crate::recommended::on(blocks, source).expect("the case reads")
        };
        // No pool: the place in memory, and none a pool is declared for.
        let bare = config("", "");
        assert_eq!(bare.state_places(), [&CLOCK, &TIMERS]);
        assert_eq!(bare.required_places(), [&TIMERS]);
        assert!(!bare.keeps_holding_state());
        assert!(bare.state_holder().is_none());
        // A pool: the place on it, a dataset of its own.
        let pooled = config(
            "",
            "target: vm\npools:\n  - name: data\n    disks: 1\n    \
             capacity: 8GiB\n    datasets:\n      - name: srv\n        path: /srv\n",
        );
        assert_eq!(pooled.state_places(), [&CLOCK, &TIMERS]);
        assert_eq!(
            pooled.state_holder().map(|pool| pool.name.value.as_str()),
            Some("data")
        );
    }

    /// Verifies: REQ-REVOCATION-35. Technique: partition. Oracle:
    /// specification (the coordinator's ruling 1 (a) on 47-registeranswer's
    /// review, 2026-12-31: the table of standing lies in a kept place, on
    /// the pool, or on the ESP where a machine has no pool).
    ///
    /// The table's place is kept where the image carries a table and a pool
    /// keeps the machine's state, and nowhere else: a machine without a pool
    /// keeps it on its ESP, never in memory -- so it never raises
    /// `state-in-memory` --, and one that carries no table keeps none. A
    /// model that kept it on every machine would hold every build without a
    /// pool for a place the ESP keeps.
    #[test]
    fn the_table_of_standing_is_kept_on_the_pool_where_the_image_carries_one() {
        let carrying = |source: &str, standing: Option<Vec<u8>>| {
            let mut config =
                crate::recommended::on("domain: home.arpa\n", source).expect("the case reads");
            config.published = Some(crate::schema::update::Published {
                project: "office".to_owned(),
                at: crate::error::Location { line: 1, column: 1 },
                administrators: Vec::new(),
                brake: atomos_brake::limits::Limits::default(),
                entries: atomos_brake::kept::Kept::default(),
                standing,
            });
            config
        };
        let pool = "target: vm\npools:\n  - name: data\n    disks: 1\n    capacity: 8GiB\n    \
                    datasets:\n      - name: srv\n        path: /srv\n";
        assert!(
            carrying(pool, Some(vec![1]))
                .state_places()
                .contains(&&STANDING)
        );
        assert!(!carrying(pool, None).keeps(super::Keeper::Standing));
        let bare = carrying("target: vm\n", Some(vec![1]));
        assert!(!bare.keeps(super::Keeper::Standing));
        assert!(!bare.keeps_holding_state());
        assert_eq!(STANDING.directory(), "atomos/standing");
        assert!(STANDING.kept_by(crate::schema::update::STANDING));
        assert_eq!(
            (STANDING.reach, STANDING.loss),
            (Reach::Optional, Loss::Holding)
        );
    }

    #[test]
    fn only_timers_clock_and_metrics_buffer_cost_upkeep_and_every_machine_keeps_timers() {
        // A run missed, a clock started at its image's date, metrics not
        // yet shipped lost at a start (decision 0324): upkeep behind; every
        // other place is what a pool is declared for (decision 0094).
        for place in PLACES {
            assert_eq!(
                place.loss == Loss::Upkeep,
                place == TIMERS || place == CLOCK || place == BUFFER,
                "{}",
                place.path
            );
        }
        // Every machine runs the memory controllers' daily check, with a
        // pool or without.
        for source in [
            "target: vm\n",
            "target: vm\npools:\n  - name: data\n    disks: 1\n    \
             capacity: 8GiB\n    datasets:\n      - name: srv\n        path: /srv\n",
        ] {
            let config =
                crate::recommended::on("domain: home.arpa\n", source).expect("the case reads");
            assert!(config.keeps(super::Keeper::Timers), "{source}");
            assert!(config.state_places().contains(&&TIMERS), "{source}");
        }
    }

    #[test]
    fn a_machine_keeps_state_a_pool_is_for_by_its_places_alone() {
        // The one rule the warning and the pools' coherence ask (decision
        // 0094): the timers' records and the clock's saved time are not
        // what a pool is for; the journal shipper's cursor beside them is.
        let config = |blocks: &str, source: &str| {
            crate::recommended::on(blocks, source).expect("the case reads")
        };
        let pools = "pools:\n  - name: data\n    disks: 1\n    \
                     capacity: 8GiB\n    datasets:\n      - name: srv\n        path: /srv\n";
        let alone = config("domain: home.arpa\n", &format!("target: vm\n{pools}"));
        assert_eq!(alone.state_places(), [&CLOCK, &TIMERS]);
        assert!(!alone.keeps_holding_state());
        // A vault opened at boot, as a shipping machine has.
        let shipping = config(
            "domain: office.example.com\ntelemetry:\n  to: \
             https://telemetry.office.example.com:4318\n",
            &format!("target: vm\nvault:\n  unlock: passphrase\n{pools}"),
        );
        assert_eq!(shipping.state_places(), [&CURSOR, &CLOCK, &TIMERS]);
        assert!(shipping.keeps_holding_state());
    }

    #[test]
    fn the_cursor_is_kept_where_the_journal_is_and_nowhere_else() {
        // A project that names a receiver; a machine whose vault opens at
        // boot, its journal on a pool or in memory.
        let blocks = "domain: office.example.com\ntelemetry:\n  to: \
                      https://telemetry.office.example.com:4318\n";
        let shipping = "target: vm\nvault:\n  unlock: passphrase\n";
        let pooled = format!(
            "{shipping}pools:\n  - name: data\n    disks: 1\n    \
             capacity: 8GiB\n    datasets:\n      - name: srv\n        path: /srv\n"
        );
        let config = |blocks: &str, source: &str| {
            crate::recommended::on(blocks, source).expect("the case reads")
        };
        let kept = config(blocks, &pooled);
        assert!(kept.ships_its_journal());
        assert_eq!(kept.state_places(), [&CURSOR, &CLOCK, &TIMERS]);
        assert_eq!(
            kept.state_holder().map(|pool| pool.name.value.as_str()),
            Some("data")
        );
        // In memory, the cursor is lost with the journal it was of: no
        // place of its, and nothing said lost that the journal is not.
        let in_memory = config(blocks, shipping);
        assert!(in_memory.ships_its_journal());
        assert_eq!(in_memory.state_places(), [&CLOCK, &TIMERS]);
        // Nor where nothing is shipped: a machine of a project that names
        // no receiver, whose vault would open for nothing.
        let unshipped = pooled.replace("vault:\n  unlock: passphrase\n", "");
        assert_eq!(
            config("domain: office.example.com\n", &unshipped).state_places(),
            [&CLOCK, &TIMERS]
        );
    }

    /// Requirement: the scanners' keys a person confirmed are a place of
    /// the model wherever the machine runs the scan service
    /// (`schema::desktop::scans`) -- kept on the machine's pool and in
    /// memory without one -- and nowhere else: not on a machine without a
    /// desktop, and not on a desktop's while the Desktop root does not take
    /// the service, which is not carried until its reach is held to the
    /// scanners found (decision 0094, decision 0224, roadmap M22.261 and
    /// M22.130). Technique: equivalence partitioning, a desktop with a
    /// pool, one without, and a pool without a desktop. Oracle: the scan
    /// service's unit as the desktop module writes it --
    /// `StateDirectory=atomos-scand` of its own account `atomos-scand`, no
    /// `StateDirectoryMode=` -- the keys' file, `atomos_scand::keys::FILE`,
    /// `/var/lib/atomos-scand/keys`, and the table of programs.
    #[test]
    fn the_scanners_keys_are_kept_where_a_desktop_runs_the_scan_service() {
        use crate::schema::desktop::scans;
        assert_eq!(SCANNER_KEYS.directory(), SCANNER_KEYS.dataset);
        assert!(SCANNER_KEYS.kept_by(crate::schema::desktop::SCAND_UNIT));
        assert!(!SCANNER_KEYS.kept_by("atomos-scand.socket"));
        assert_eq!(
            (SCANNER_KEYS.user, SCANNER_KEYS.group, SCANNER_KEYS.mode),
            (SCANNER_KEYS.dataset, SCANNER_KEYS.dataset, 0o755)
        );
        // The witness alone: a key has no moment it is to be there until.
        assert_eq!(SCANNER_KEYS.content, None);
        let desktop = "target: vm\nusers:\n  - name: ada\n    service: false\n    shell: \
                       /bin/bash\ndesktop:\n  users: [ada]\n";
        let pool = "pools:\n  - name: data\n    disks: 1\n    capacity: \
                    8GiB\n    datasets:\n      - name: srv\n        path: /srv\n";
        let config = |source: &str| {
            crate::recommended::on("domain: home.arpa\n", source).expect("the case reads")
        };
        // Its place where the machine runs it, and none where it does not.
        let kept_here =
            |config: &crate::schema::Config| config.state_places().contains(&&SCANNER_KEYS);
        let kept = config(&format!("{desktop}{pool}"));
        assert_eq!(kept_here(&kept), scans(&kept));
        assert_eq!(
            kept.state_holder().map(|pool| pool.name.value.as_str()),
            Some("data")
        );
        // Without a pool, in memory -- the build says so and warns.
        let in_memory = config(desktop);
        assert_eq!(kept_here(&in_memory), scans(&in_memory));
        assert!(in_memory.state_holder().is_none());
        // A pool without a desktop: no scan service, no place of it.
        let bare = config(&format!("target: vm\n{pool}"));
        assert!(!scans(&bare));
        assert!(!bare.keeps(super::Keeper::Scans));
        assert!(!kept_here(&bare));
    }

    #[test]
    fn bluez_s_bonds_are_kept_where_the_machine_has_bluetooth_and_nowhere_else() {
        use super::BONDS;
        // Its unit's directory, its daemon's user's alone, in the mode
        // Debian's unit makes it.
        assert_eq!(BONDS.directory(), "bluetooth");
        assert!(BONDS.kept_by("bluetooth.service"));
        assert!(!BONDS.kept_by("bluetooth.target"));
        assert_eq!(
            (BONDS.user, BONDS.group, BONDS.mode),
            ("atomos-bluetoothd", "atomos-bluetoothd", 0o700)
        );
        assert_eq!(class("bluetooth"), Some(Class::Kept(&BONDS)));
        let config = |source: &str| crate::recommended::on("", source).expect("the case reads");
        let pooled = "pools:\n  - name: data\n    disks: 1\n    datasets:\n      \
                      - name: srv\n        path: /srv\n";
        let with = config(&format!("hardware: [bluetooth, audio]\n{pooled}"));
        assert_eq!(with.state_places(), [&CLOCK, &BONDS, &TIMERS]);
        assert_eq!(
            with.state_holder().map(|pool| pool.name.value.as_str()),
            Some("data")
        );
        assert_eq!(
            config(&format!("hardware: [audio]\n{pooled}")).state_places(),
            [&CLOCK, &TIMERS]
        );
    }

    /// Verifies: REQ-NET-808. Technique: partition (the place's own
    /// fields; a machine that dials a `PPPoE` session with a pool, one
    /// without). Oracle: specification (decision 0094: one place for
    /// everything the atomos Network Manager keeps, the renewal's lines
    /// among it; kept only where a machine runs its service, which no image
    /// does yet).
    #[test]
    fn the_network_manager_s_renewal_is_kept_in_its_place_no_machine_keeps_until_an_image_runs_it()
    {
        // The service's one place, which says the renewal's lines among
        // what it holds and what its loss costs.
        assert_eq!(class("atomos-network-manager"), Some(Class::Kept(&NETWORK)));
        assert!(
            NETWORK
                .holds
                .contains("what the scheduled renewal learnt of each PPPoE line")
        );
        assert!(NETWORK.lost.contains("each PPPoE line's deadline and week"));
        // No machine keeps it while no image runs the manager: not one that
        // dials with a pool, nor one without.
        let config = |source: &str| {
            crate::recommended::on("networks:\n  - name: uplink\n    internet: none\n", source)
                .expect("the case reads")
        };
        let dials = "networks:\n  - network: uplink\n    pppoe:\n      username: isp\n      \
                     password: vault:isp\nvault:\n  unlock: passphrase\n";
        let pooled = "pools:\n  - name: data\n    disks: 1\n    \
                      datasets:\n      - name: srv\n        path: /srv\n";
        for source in [dials.to_owned(), format!("{dials}{pooled}")] {
            let machine = config(&source);
            assert!(
                machine
                    .networks
                    .iter()
                    .any(crate::schema::networks::Network::dials)
            );
            assert!(!machine.keeps(super::Keeper::NetworkManager), "{source}");
            assert!(!machine.state_places().contains(&&NETWORK), "{source}");
        }
    }

    /// Verifies: REQ-SECRETS-79. Technique: partition (a machine with a
    /// pool, one without). Oracle: decision 0316 point 4 as amended
    /// 2026-12-30 -- the persons' records are kept in their place on no
    /// machine until the login daemon runs as a unit of its own (roadmap
    /// M22.16): not one with a pool, nor one without.
    #[test]
    fn the_persons_records_are_kept_on_no_machine_until_the_login_daemon_runs_as_a_unit() {
        let pooled = "pools:\n  - name: data\n    disks: 1\n    \
                      datasets:\n      - name: srv\n        path: /srv\n";
        for source in ["", pooled] {
            let machine =
                crate::recommended::on("networks:\n  - name: uplink\n    internet: none\n", source)
                    .expect("the case reads");
            assert!(!machine.keeps(super::Keeper::Login), "{source}");
            assert!(!machine.state_places().contains(&&PERSONS), "{source}");
            assert!(!machine.state_places().contains(&&ATTEMPTS), "{source}");
        }
    }

    /// Verifies: REQ-CONFIG-730. Technique: partition. Oracle: specification.
    /// The homes the state model names are exactly the homes of
    /// `desktop.users`, each by its account at `/home/<account>`, with a
    /// pool or without: a desktop's person, a person `users` declares whom
    /// the desktop does not name, a service account, and a machine without
    /// a desktop, held to D-20261229-1348 (a
    /// person's home lies on a pool) as the brief realuse-r23-1 scopes it
    /// (a desktop's people), and `User::home` (`/home/<name>`, none for a
    /// service account).
    #[test]
    fn the_homes_a_machine_keeps_are_exactly_its_desktop_s_people_s() {
        use super::{Home, named};
        let accounts = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n  - name: \
                        ben\n    service: false\n    shell: /bin/bash\n  - name: metrics\n    \
                        service: true\n";
        let pooled = "pools:\n  - name: data\n    disks: 1\n    capacity: 8GiB\n    \
                      datasets:\n      - name: home\n        path: /home\n";
        let config = |source: &str| {
            crate::recommended::on("domain: home.arpa\n", &format!("target: vm\n{source}"))
                .expect("the case reads")
        };
        for pool in ["", pooled] {
            let desk = config(&format!("{accounts}desktop:\n  users: [ben]\n{pool}"));
            assert_eq!(
                desk.homes(),
                [Home {
                    account: "ben",
                    path: "/home/ben".to_owned()
                }],
                "{pool}"
            );
            // No desktop, no home the model names: an account that logs in
            // to administer begins anew at every start, as all else does.
            assert!(
                config(&format!("{accounts}{pool}")).homes().is_empty(),
                "{pool}"
            );
        }
        // In the order the desktop names them, each person by the account
        // and the home `users` gives it -- a second person named here past
        // the coherence check, which refuses one until the login screen.
        let mut desk = config(&format!("{accounts}desktop:\n  users: [ben]\n"));
        let users = &mut desk.desktop.as_mut().expect("a desktop").value.users;
        let mut ada = users[0].clone();
        ada.value = "ada".to_owned();
        users.push(ada);
        assert_eq!(
            desk.homes(),
            [
                Home {
                    account: "ben",
                    path: "/home/ben".to_owned()
                },
                Home {
                    account: "ada",
                    path: "/home/ada".to_owned()
                }
            ]
        );
        // In words, by their accounts.
        let home = |account| Home {
            account,
            path: crate::schema::home_of(account),
        };
        assert_eq!(named(&[]), "");
        assert_eq!(named(&[home("ada")]), "the home of ada");
        assert_eq!(
            named(&[home("ada"), home("ben")]),
            "the homes of ada and ben"
        );
        assert_eq!(
            named(&[home("ada"), home("ben"), home("cleo")]),
            "the homes of ada, ben and cleo"
        );
        // What each holds and loses: everything its person saves, at every
        // start, held to the writable layer's share of the memory.
        let ada = home("ada");
        assert_eq!(ada.holds(), "the home of ada");
        assert_eq!(
            ada.lost(),
            "everything ada saves in /home/ada, from files to settings and the browser's profile, \
             lost at every start and meanwhile sharing the writable layer's 50% of the memory \
             (`atomos.upper_size`) with everything else the machine writes"
        );
    }

    #[test]
    fn a_service_the_project_declares_keeps_its_own_directory_in_a_dataset_of_its_own() {
        use super::{OPERATORS, class_in};
        let gap = Some(Class::OwnDataset(&OPERATORS));
        assert_eq!(class_in("page.service", Some("page"), "page"), gap);
        // Its own name alone, beside its own unit, and only where it says so.
        assert_eq!(class_in("page.service", Some("page"), "other"), None);
        assert_eq!(class_in("other.service", Some("page"), "page"), None);
        assert_eq!(class_in("page.service", None, "page"), None);
        // A directory below its own, in the same dataset; and only below.
        assert_eq!(class_in("page.service", Some("page"), "page/etc/page"), gap);
        assert_eq!(class_in("page.service", Some("page"), "pages/etc"), None);
        assert_eq!(class_in("page.service", Some("page"), "other/page"), None);
        // What the model knows stays as it knows it.
        assert_eq!(
            class_in("kea.service", Some("kea"), "kea"),
            Some(Class::Kept(&PLACES[0]))
        );
        assert!(
            OPERATORS
                .because
                .contains("a dataset named by it on the pool that holds the machine's state")
        );
    }

    #[test]
    fn a_state_directory_is_of_one_class_or_of_none() {
        assert_eq!(class("kea"), Some(Class::Kept(&PLACES[0])));
        assert_eq!(class("atomos-feeds:feeds"), Some(Class::Kept(&PLACES[1])));
        assert_eq!(class("atomos-node"), Some(Class::Kept(&PLACES[2])));
        assert_eq!(class("systemd/timesync"), Some(Class::Kept(&PLACES[3])));
        assert_eq!(class("systemd/timers"), Some(Class::Kept(&TIMERS)));
        assert_eq!(class("atomos-network-manager"), Some(Class::Kept(&NETWORK)));
        assert_eq!(
            class("atomos-lease-names"),
            Some(Class::Rebuilt(&REBUILT[0]))
        );
        // The kiosk starts clean, in memory of its own even beside a pool.
        assert_eq!(
            class(crate::schema::kiosk::STATE),
            Some(Class::Rebuilt(&REBUILT[9]))
        );
        assert_eq!(
            class("postgresql"),
            Some(Class::OwnDataset(&OWN_DATASETS[0]))
        );
        // A crash's record goes into the journal, and nothing here.
        assert_eq!(class("systemd/pstore"), Some(Class::Rebuilt(&REBUILT[10])));
        // The table of standing, kept where the machine has a pool.
        assert_eq!(class("atomos/standing"), Some(Class::Kept(&STANDING)));
        assert_eq!(class("atomos/revocation"), None);
        assert_eq!(class("NetworkManager"), Some(Class::Gap(&GAPS[0])));
        // The scanners' keys, kept as the feeds' zones are.
        assert_eq!(class("atomos-scand"), Some(Class::Kept(&SCANNER_KEYS)));
        // The power service's kept profile, named by its unit.
        assert_eq!(class("atomos-power"), Some(Class::Gap(&GAPS[3])));
        assert_eq!(class("atomos-update-floor"), None);
        assert_eq!(class(""), None);
        // No directory is of two classes.
        let mut every: Vec<&str> = PLACES.iter().map(super::Place::directory).collect();
        every.extend(
            REBUILT
                .iter()
                .chain(&OWN_DATASETS)
                .chain(&GAPS)
                .map(|unkept: &Unkept| unkept.directory),
        );
        let count = every.len();
        every.sort_unstable();
        every.dedup();
        assert_eq!(every.len(), count, "{every:?}");
    }

    #[test]
    fn every_place_says_what_it_holds_and_what_its_loss_leaves_unprotected() {
        for place in PLACES {
            assert!(!place.holds.is_empty() && !place.lost.is_empty());
        }
        for unkept in REBUILT.iter().chain(&OWN_DATASETS).chain(&GAPS) {
            assert!(!unkept.because.is_empty(), "{}", unkept.directory);
        }
    }
}
