// SPDX-License-Identifier: Apache-2.0

//! `storage` — the image's half of the pools (Q-061), on ZFS ([decision
//! 0054]).
//!
//! A pool is made on the machine -- at its first start (Q-370) -- and found
//! by its name. What the image holds is everything else: the unit that
//! imports each pool, the one that loads an encrypted pool's key, one mount
//! unit per dataset, at its own `path` or where the service that keeps its
//! state on it keeps it (Q-093), and what looks after the pools. ZFS itself,
//! its module and its programs, is the [`zfs`](crate::zfs) module's.
//!
//! ## What this module decides, and no configuration can
//!
//! - **Each pool is imported by a unit of its own, with a time limit**: the
//!   pool waited for until its every disk is there, or for ten seconds once
//!   one is, then imported once -- never with `-f`, which would take a pool
//!   another machine has in use, and never quietly degraded: a pool that
//!   comes up without a disk says so in the journal at its error level. A
//!   pool that is not there, or not this machine's, fails the unit, within
//!   the limit and visibly, and nothing that needs it starts (Q-061). The
//!   machine's host ID, which the pool is held to, is `atomos-init`'s, of
//!   its machine ID.
//! - **Imported, nothing is mounted by ZFS**: every dataset is
//!   `mountpoint=legacy`, mounted by a unit of atomos's once its pool is
//!   imported -- `nodev` and `nosuid`, through [`systemd::dataset`] -- and no
//!   cache file is written: the root is in memory, and the pool is found by
//!   looking at the disks.
//! - **An encrypted pool's key is loaded as a credential** (Q-131, Q-369):
//!   derived from the vault by the keyring, given to the unit that loads it
//!   in memory of its own, and written nowhere; its datasets are mounted
//!   once it is loaded.
//! - **No `/etc/fstab`** (master prompt D-30): mount units, named as systemd
//!   names them after their paths.
//! - **The ARC's share of the memory is derived** ([`Config::arc_share`]):
//!   set as the module loads, from the memory the machine has.
//! - **Every pool is looked after**: scrubbed every month, trimmed every
//!   week, its devices' health checked and its room watched every day, each
//!   by a service of atomos's own under the baseline, started by a timer --
//!   and what ZFS meets meanwhile is said by `zed`, confined, in the journal.
//!
//! A machine booted over the network has no pools at all; the check step
//! refuses them.
//!
//! **And `mounts`** (Q-114): a filesystem that exists already, found by its
//! UUID or its label -- a subvolume of it, for btrfs -- mounted the same way, on
//! every target. It is the one storage a machine without pools has, and it
//! needs nothing installed: the kernel finds the filesystem's type itself.
//!
//! [decision 0054]: ../../../docs/decisions/0054-zfs-the-one-filesystem.md

use std::fmt::Write as _;

use atomos_config::schema::mounts::escaped_path;
use atomos_config::schema::storage::{ZED, dataset, import_unit, key_unit};
use atomos_config::schema::vault::{CREDENTIAL_TABLES, GIVE};
use atomos_config::schema::{Config, Target, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;

use crate::systemd::{
    self, Capability, Changed, Daemon, Device, Kind, Mount, Restart, Service, Timer,
};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "storage";

/// The input a pool is under: `pool:data`, saying `encrypted` or `plain`.
const POOL: &str = "pool:";

/// The input a dataset's mount is under: `mount:/srv`, saying
/// `<pool>\n<dataset>\n<noexec>\n<encrypted>\n<why>`, each flag `0` or `1`.
const MOUNT: &str = "mount:";

/// The input the ARC's share of the memory is under, in per cent.
const ARC: &str = "arc";

/// What looks at a pool, and what changes it.
const ZPOOL: &str = "/usr/sbin/zpool";

/// What looks at a dataset, and loads its key.
const ZFS: &str = "/usr/sbin/zfs";

/// Where the kernel is told to load ZFS as the machine starts: before any
/// pool is imported, by `systemd-modules-load`.
pub const LOADED: &str = "/etc/modules-load.d/atomos-zfs.conf";

/// Where the module is told how much the ARC may hold, as it loads.
pub const OPTIONS: &str = "/etc/modprobe.d/atomos-zfs.conf";

/// How long a pool's import may take: its disks waited for, and the import
/// itself, which replays what the pool had not yet written when it was last
/// let go -- seconds, on any pool measured; three minutes leave a large
/// pool's room without a machine that waits a quarter of an hour to say its
/// data is not there.
const IMPORT_LIMIT: &str = "3min";

/// How long the disks of a pool that is seen with one missing are waited
/// for before it is imported without it, in seconds: a USB disk is counted
/// in a few.
const MISSING_PATIENCE: u32 = 10;

/// How long a pool that is not seen at all is waited for, in seconds,
/// before its import fails: what a disk takes to appear, with room.
const UNSEEN_PATIENCE: u32 = 60;

/// How long loading a pool's key may take once the keyring has given it.
const KEY_LIMIT: &str = "1min";

/// The runtime directory systemd makes for `zed`: its process ID and its
/// state, which the baseline holds `/run` read-only around.
const ZED_RUNTIME: &str = "zfs-zed";

/// The module.
#[derive(Debug)]
pub struct Storage;

impl Module for Storage {
    fn id(&self) -> &'static str {
        ID
    }

    /// OpenZFS's event daemon, which this module enables and confines
    /// itself. OpenZFS's own import, mount and share units are not this
    /// module's: atomos imports each pool by a unit of its own, so a
    /// package that enabled them would see them taken back (Q-398).
    fn package_units(&self) -> &'static [&'static str] {
        &["zfs-zed.service"]
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        // ZFS's programs and its unit for `zed` are the `zfs` module's.
        &[systemfile::ID, systemd::ID, crate::zfs::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        Ok(pools(config).into_iter().chain(found(config)).collect())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if step.inputs.keys().any(|key| key.starts_with(FOUND)) {
            return mount_what_is_found(step, build);
        }
        set_up_the_pools(step, build)
    }
}

/// The input a mount by identity is under: `found:/srv/cache`, saying
/// `<device>\n<subvolume, or nothing>`.
const FOUND: &str = "found:";

/// The step that sets the pools up, on a machine whose pools are made for
/// it: each imported, its key loaded, its datasets mounted, and looked
/// after.
fn pools(config: &Config) -> Option<Step> {
    let storage = config.storage.as_ref()?;
    // An installation's pools and a virtual machine's are made on the
    // machine (Q-370); one booted over the network has none. Matched whole,
    // so that a target to come is decided, not defaulted.
    match config.target_or_default() {
        Target::Installation | Target::Vm => {}
        Target::NetworkBoot => return None,
    }
    let first = storage.pools.first()?;
    let datasets = config.datasets();
    let paths: Vec<&str> = datasets.iter().map(|one| one.path).collect();
    let names: Vec<&str> = storage
        .pools
        .iter()
        .map(|pool| pool.name.value.as_str())
        .collect();
    let mut step = Step::new(
        ID,
        format!(
            "Import the pools {} and mount {}",
            names.join(", "),
            if paths.is_empty() {
                "nothing".to_owned()
            } else {
                paths.join(", ")
            }
        ),
        crate::limits::WRITES,
    )
    .declared("storage.pools.name", at(&first.name))
    .reads_nothing()
    .with(ARC, config.arc_share().to_string());
    let unit = |name: &str| Place::path(format!("{}/{name}", systemd::DIRECTORY));
    for path in [LOADED, OPTIONS] {
        step = step.writes(Place::path(path));
    }
    for written in [
        format!("{ZED}.d/20-atomos.conf"),
        format!("{ZED}.d/90-atomos-hardening.conf"),
        format!("multi-user.target.wants/{ZED}"),
    ] {
        step = step.writes(unit(&written));
    }
    for pool in &storage.pools {
        let name = &pool.name.value;
        let import = import_unit(name);
        step = step
            .with(
                format!("{POOL}{name}"),
                if pool.is_encrypted() {
                    "encrypted"
                } else {
                    "plain"
                },
            )
            .writes(unit(&format!("local-fs.target.wants/{import}")))
            .writes(unit(&import));
        for what in LOOKED_AFTER {
            let service = format!("atomos-{what}-{name}");
            step = step
                .writes(unit(&format!("{service}.service")))
                .writes(unit(&format!("{service}.timer")))
                .writes(unit(&format!("timers.target.wants/{service}.timer")));
        }
        if pool.is_encrypted() {
            step = step
                .writes(unit(&key_unit(name)))
                .writes(Place::path(format!("{CREDENTIAL_TABLES}/{ID}")));
        }
    }
    for one in &datasets {
        let mount = format!("{}.mount", escaped_path(one.path));
        step = step
            .writes(unit(&mount))
            .writes(unit(&format!("local-fs.target.wants/{mount}")));
    }
    for one in &datasets {
        step = step.with(
            format!("{MOUNT}{}", one.path),
            format!(
                "{}\n{}\n{}\n{}\n{}",
                one.pool.name.value,
                one.name,
                u8::from(one.noexec),
                u8::from(one.encrypted),
                one.because
            ),
        );
    }
    Some(step)
}

/// The step that mounts what `mounts` names, found by its UUID or label: no
/// program runs, and what it writes is the units, their links and the devices'
/// patience.
fn found(config: &Config) -> Option<Step> {
    let first = config.mounts.first()?;
    let paths: Vec<&str> = config
        .mounts
        .iter()
        .map(|mount| mount.path.value.as_str())
        .collect();
    let mut step = Step::new(
        ID,
        format!("Configure mounts by UUID and label: {}", paths.join(", ")),
        crate::limits::WRITES,
    )
    .reads_nothing()
    .declared("mounts.path", at(&first.path));
    for mount in &config.mounts {
        let Some(device) = mount.device() else {
            continue;
        };
        let unit = format!("{}.mount", escaped_path(&mount.path.value));
        step = step
            .writes(Place::path(format!("{}/{unit}", systemd::DIRECTORY)))
            .writes(Place::path(format!(
                "{}/local-fs.target.wants/{unit}",
                systemd::DIRECTORY
            )))
            .writes(Place::path(format!(
                "{}/{}.device.d/10-atomos-patience.conf",
                systemd::DIRECTORY,
                escaped_path(&device)
            )))
            .with(
                format!("{FOUND}{}", mount.path.value),
                format!(
                    "{device}\n{}",
                    mount
                        .subvolume
                        .as_ref()
                        .map_or("", |subvolume| subvolume.value.as_str())
                ),
            );
    }
    Some(step)
}

/// Write a mount unit for each filesystem `mounts` names.
fn mount_what_is_found(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    for (key, value) in &step.inputs {
        let Some(path) = key.strip_prefix(FOUND) else {
            continue;
        };
        let (device, subvolume) = value.split_once('\n').unwrap_or((value, ""));
        let (kind, options) = if subvolume.is_empty() {
            (String::new(), Vec::new())
        } else {
            ("btrfs".to_owned(), vec![format!("subvol=/{subvolume}")])
        };
        systemd::mount(
            build.image,
            &Mount {
                what: device.to_owned(),
                path: path.to_owned(),
                kind,
                options,
                because: if subvolume.is_empty() {
                    format!("The filesystem {device}")
                } else {
                    format!("The subvolume {subvolume} of {device}")
                },
            },
        )?;
    }
    Ok(())
}

/// A dataset to mount, as the step carries it.
struct Mounted<'a> {
    /// Where.
    path: &'a str,
    /// Its pool.
    pool: &'a str,
    /// Its name inside the pool.
    name: &'a str,
    /// Whether nothing on it runs.
    noexec: bool,
    /// Whether ZFS encrypts it.
    encrypted: bool,
    /// Why.
    because: &'a str,
}

/// The datasets the step carries, or what is wrong with one.
fn mounted(step: &Step) -> Result<Vec<Mounted<'_>>, Error> {
    step.inputs
        .iter()
        .filter_map(|(key, value)| Some((key.strip_prefix(MOUNT)?, value)))
        .map(|(path, value)| {
            let parts: Vec<&str> = value.splitn(5, '\n').collect();
            match parts[..] {
                [
                    pool,
                    name,
                    noexec @ ("0" | "1"),
                    encrypted @ ("0" | "1"),
                    because,
                ] => Ok(Mounted {
                    path,
                    pool,
                    name,
                    noexec: noexec == "1",
                    encrypted: encrypted == "1",
                    because,
                }),
                _ => Err(unplanned(&format!("the mount at {path} says {value:?}"))),
            }
        })
        .collect()
}

/// An error for a step the planner does not produce.
fn unplanned(what: &str) -> Error {
    Error::Unsupported {
        module: ID,
        problem: format!("{what}, which the planner does not produce"),
    }
}

/// Load ZFS at boot with the ARC's share, and set up each pool: imported,
/// its key loaded where it has one, its datasets mounted, and looked after
/// -- and `zed` started, confined, to say what the pools go through.
fn set_up_the_pools(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    let pools: Vec<(&str, bool)> = step
        .inputs
        .iter()
        .filter_map(|(key, value)| Some((key.strip_prefix(POOL)?, value == "encrypted")))
        .collect();
    let share = step
        .inputs
        .get(ARC)
        .and_then(|share| share.parse::<u8>().ok())
        .filter(|share| (1..=100).contains(share));
    let (Some(share), false) = (share, pools.is_empty()) else {
        return Err(unplanned(
            "a step with no pool, or no share of the memory for the ARC",
        ));
    };
    let datasets = mounted(step)?;
    loaded(build.image, share)?;

    let mut table = String::from(
        "# Generated by atomos. Do not edit.\n\
         # Each encrypted pool's key, derived from the vault, given to the unit\n\
         # that loads it (decision 0054).\n",
    );
    for (pool, encrypted) in &pools {
        imported(build.image, pool)?;
        let keyed: Vec<String> = datasets
            .iter()
            .filter(|one| one.pool == *pool && one.encrypted)
            .map(|one| dataset(pool, one.name))
            .collect();
        if *encrypted && !keyed.is_empty() {
            key_loaded(build.image, pool, &keyed)?;
            let _ = writeln!(table, "pool\t{}\t{KEY}\t{pool}", key_unit(pool));
        }
        looked_after(build.image, pool)?;
    }
    for one in &datasets {
        let mut needs = vec![import_unit(one.pool)];
        if one.encrypted {
            needs.push(key_unit(one.pool));
        }
        systemd::dataset(
            build.image,
            &systemd::Dataset {
                name: dataset(one.pool, one.name),
                path: one.path.to_owned(),
                options: if one.noexec {
                    vec!["noexec".to_owned()]
                } else {
                    Vec::new()
                },
                needs,
                keyed: one.encrypted,
                because: one.because.to_owned(),
            },
        )?;
    }
    if pools.iter().any(|(_, encrypted)| *encrypted) {
        build
            .image
            .write(
                &format!("{CREDENTIAL_TABLES}/{ID}"),
                table.as_bytes(),
                0o600,
            )
            .map_err(|error| Error::tree(ID, "its part of the keyring's table", error))?;
    }
    zed(build.image)
}

/// The credential a pool's key is given to its unit under.
const KEY: &str = "key";

/// ZFS loaded as the machine starts, and its ARC held to `share` per cent of
/// the memory the machine has: worked out as the module loads, on the
/// machine, as the image cannot know it.
fn loaded(image: &mut Rootfs, share: u8) -> Result<(), Error> {
    systemfile::install(
        image,
        &SystemFile {
            path: LOADED.to_owned(),
            contents: "# Generated by atomos. Do not edit.\n\
                       # ZFS, loaded before any pool is imported (decision 0054).\n\
                       zfs\n"
                .to_owned(),
            because: "ZFS, loaded as the machine starts".to_owned(),
        },
    )?;
    systemfile::install(
        image,
        &SystemFile {
            path: OPTIONS.to_owned(),
            contents: format!(
                "# Generated by atomos. Do not edit.\n\
                 # The ARC holds {share} % of the memory at most: atomos derives the share\n\
                 # from what else the machine runs (decision 0054). What the kernel's\n\
                 # command line gives the module is given after it.\n\
                 install zfs /sbin/modprobe --ignore-install zfs \
                 zfs_arc_max=$(( $(sed -n 's/^MemTotal: *\\([0-9]*\\) kB$/\\1/p' /proc/meminfo) \
                 * 1024 * {share} / 100 )) $CMDLINE_OPTS\n"
            ),
            because: format!("the ARC's share of the memory, {share} %"),
        },
    )
}

/// A pool imported by a unit of its own, before the local filesystems are
/// mounted: its disks waited for, the pool imported once they are -- or
/// once one has been missing for [`MISSING_PATIENCE`] seconds, said at the
/// journal's error level -- and not at all, failing the unit, where it is
/// not seen within [`UNSEEN_PATIENCE`] seconds or another machine has it.
///
/// Never `-f`: a pool another host ID imported last is another machine's
/// until somebody says otherwise. `-N`: nothing of it mounted by ZFS, which
/// the mount units do; and no cache file, which a root in memory would not
/// keep. Run as a user of the moment holding what an import takes, the
/// right to administer and to open the disks, with `/dev/zfs` and the disks
/// alone of the devices.
fn imported(image: &mut Rootfs, pool: &str) -> Result<(), Error> {
    let script = import(pool);
    let mut service = Service::new(
        import_unit(pool).trim_end_matches(".service"),
        format!("Import the pool {pool}"),
    )
    .running(&["/bin/sh", "-c", &script])
    .wanted_by("local-fs.target");
    service.kind = Kind::Standing;
    service.restart = Restart::Never;
    service.early = true;
    service.capabilities = vec![Capability::Administer, Capability::OverridePermissions];
    service.devices = vec![Device::Zfs, Device::Disks];
    service.after = vec![
        "systemd-modules-load.service".to_owned(),
        "systemd-udev-trigger.service".to_owned(),
    ];
    service.limits.time = Some(IMPORT_LIMIT.to_owned());
    systemd::install(image, &service)
}

/// What imports `pool`, as `sh` runs it: see [`imported`].
fn import(pool: &str) -> String {
    format!(
        "pool={pool}; \
         if {ZPOOL} list -H -o name \"$pool\" >/dev/null 2>&1; then exit 0; fi; \
         waited=0; seen=; \
         while :; do \
           state=$({ZPOOL} import 2>/dev/null | sed -n \"/^ *pool: $pool\\$/,/^ *state:/s/^ *state: //p\"); \
           [ \"$state\" = ONLINE ] && break; \
           if [ -n \"$state\" ]; then \
             [ -n \"$seen\" ] || seen=$waited; \
             [ $((waited - seen)) -lt {MISSING_PATIENCE} ] || break; \
           elif [ \"$waited\" -ge {UNSEEN_PATIENCE} ]; then \
             echo \"<3>the pool $pool is on no disk this machine has: nothing kept on it is mounted\"; \
             exit 1; \
           fi; \
           sleep 1; waited=$((waited + 1)); \
         done; \
         if ! {ZPOOL} import -N -o cachefile=none \"$pool\"; then \
           echo \"<3>the pool $pool is not imported: nothing kept on it is mounted\"; exit 1; \
         fi; \
         health=$({ZPOOL} list -H -o health \"$pool\"); \
         if [ \"$health\" != ONLINE ]; then \
           echo \"<3>the pool $pool is imported $health: a disk of it is missing or failing\"; \
         fi"
    )
}

/// An encrypted pool's key loaded into each of its `datasets` that does not
/// have it yet: given by the keyring as a credential, in memory of the
/// unit's own that systemd takes away as the unit ends, and written nowhere.
/// A oneshot, so that it does end.
fn key_loaded(image: &mut Rootfs, pool: &str, datasets: &[String]) -> Result<(), Error> {
    let script = format!(
        "for dataset in {}; do \
           [ \"$({ZFS} get -H -o value keystatus \"$dataset\")\" = available ] || \
           {ZFS} load-key -L \"file://$CREDENTIALS_DIRECTORY/{KEY}\" \"$dataset\" || exit 1; \
         done",
        datasets.join(" ")
    );
    let import = import_unit(pool);
    let mut service = Service::new(
        key_unit(pool).trim_end_matches(".service"),
        format!("Load the pool {pool}'s key"),
    )
    .running(&["/bin/sh", "-c", &script]);
    service.kind = Kind::Oneshot;
    service.restart = Restart::Never;
    service.capabilities = vec![Capability::Administer];
    service.devices = vec![Device::Zfs];
    service.credentials = vec![(KEY.to_owned(), GIVE.to_owned())];
    service.requires = vec![import.clone(), "atomos-keyring.service".to_owned()];
    service.after = vec![import, "atomos-keyring.service".to_owned()];
    service.limits.time = Some(KEY_LIMIT.to_owned());
    systemd::install(image, &service)
}

/// What looks after each pool, each a service of atomos's and its timer,
/// `atomos-<what>-<pool>`: its scrub, its trim, the check of its devices'
/// health and of its room.
const LOOKED_AFTER: [&str; 4] = ["scrub", "trim", "device-errors", "pool-room"];

/// How full a pool may get before it is said: nine tenths of what it can
/// hold (Q-296).
pub const FULL: u32 = 90;

/// A pool looked after: scrubbed every month and trimmed every week, its
/// devices' health checked and its room watched every day (Q-296) -- each a
/// service of atomos's own, as a user of the moment with `/dev/zfs` alone of
/// the devices, started by a timer. A scrub and a trim are ZFS's to run, in
/// the kernel, and each service waits for its end; the two that look hold
/// nothing of root's.
fn looked_after(image: &mut Rootfs, pool: &str) -> Result<(), Error> {
    let trim = format!(
        "said=$({ZPOOL} trim -w {pool} 2>&1) && exit 0; \
         case \"$said\" in \
           *'support trim operations'*) echo \"no disk of the pool {pool} takes a discard\" ;; \
           *) printf '<3>%s\\n' \"$said\"; exit 1 ;; \
         esac"
    );
    let errors = format!(
        "said=$({ZPOOL} status -x {pool} 2>&1); \
         if [ \"$said\" = \"pool '{pool}' is healthy\" ]; then echo \"$said\"; exit 0; fi; \
         printf '%s\\n' \"$said\" | sed 's/^/<3>/'; exit 1"
    );
    let room = format!(
        "used=$({ZPOOL} list -H -p -o capacity {pool}) || exit 1; \
         if [ \"$used\" -ge {FULL} ]; then echo \"<4>the pool {pool} is $used % full\"; exit 1; fi; \
         echo \"the pool {pool} is $used % full\""
    );
    let [scrubbed, trimmed, checked, watched] = LOOKED_AFTER;
    for (what, description, start, administers, calendar, spread) in [
        (
            scrubbed,
            format!("Scrub the pool {pool}"),
            vec![
                ZPOOL.to_owned(),
                "scrub".to_owned(),
                "-w".to_owned(),
                pool.to_owned(),
            ],
            true,
            "monthly",
            "1d",
        ),
        (
            trimmed,
            format!("Trim the pool {pool}'s disks"),
            vec!["/bin/sh".to_owned(), "-c".to_owned(), trim],
            true,
            // A week from the scrub's first, which reads every disk too.
            "Sun *-*-* 03:00:00",
            "1d",
        ),
        (
            checked,
            format!("Check the health of the pool {pool}'s devices"),
            vec!["/bin/sh".to_owned(), "-c".to_owned(), errors],
            false,
            "daily",
            "1h",
        ),
        (
            watched,
            format!("Check how full the pool {pool} is"),
            vec!["/bin/sh".to_owned(), "-c".to_owned(), room],
            false,
            "daily",
            "1h",
        ),
    ] {
        let name = format!("atomos-{what}-{pool}");
        let argv: Vec<&str> = start.iter().map(String::as_str).collect();
        let mut service = Service::new(&name, description.clone()).running(&argv);
        service.kind = Kind::Oneshot;
        service.restart = Restart::Never;
        if administers {
            service.capabilities = vec![Capability::Administer];
        }
        service.devices = vec![Device::Zfs];
        service.after = vec![import_unit(pool)];
        systemd::install(image, &service)?;
        systemd::timer(
            image,
            &Timer {
                service: &name,
                description: &format!("{description}, now and then"),
                calendar,
                spread,
            },
        )?;
    }
    Ok(())
}

/// `zed`, ZFS's event daemon, started with the machine and confined: what
/// the pools go through -- a disk lost, a scrub's end, a checksum error --
/// said in the journal, under its own name, by the scripts OpenZFS ships.
fn zed(image: &mut Rootfs) -> Result<(), Error> {
    let pid = format!("/run/{ZED_RUNTIME}/zed.pid");
    let state = format!("/run/{ZED_RUNTIME}/zed.state");
    systemd::change(
        image,
        &Changed {
            unit: ZED,
            name: "20-atomos",
            because: &[
                "zed keeps its process ID and its state in a directory systemd makes for",
                "it: the rest of /run is not its to write.",
            ],
            description: None,
            requires: &[],
            after: &["systemd-modules-load.service"],
            start: &["/usr/sbin/zed", "-F", "-p", &pid, "-s", &state],
            then: &[],
            credentials: &[],
            environment: &[],
        },
    )?;
    systemd::harden(
        image,
        &Daemon {
            unit: ZED,
            because: &[
                "zed reads the events of the pools from ZFS and runs a script for each, which",
                "says it in the journal. It keeps CAP_SYS_ADMIN, which reading the events takes;",
                "it opens /dev/zfs and the disks, which a script that replaces one acts on,",
                "and listens on netlink to udev for a disk that comes or goes.",
            ],
            families: &["AF_UNIX", "AF_NETLINK"],
            capabilities: &[Capability::Administer],
            writes: &[],
            runtime: Some(ZED_RUNTIME),
            state: None,
            devices: &[
                "/dev/zfs rw",
                "block-sd rw",
                "block-virtblk rw",
                "block-blkext rw",
            ],
            system_calls: &[],
            lifted: &[],
        },
    )?;
    systemd::enable(image, ZED, "multi-user.target")
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    use std::process::{Command, Output};

    /// A stand-in for `zpool` that answers as the environment says, and one
    /// for `sleep` that does not wait: what the import decides, in no time.
    const ZPOOL: &str = "#!/bin/sh\n\
        case \"$*\" in\n\
        'list -H -o name data') [ -n \"$IMPORTED\" ] && echo data ;;\n\
        'list -H -o health data') echo \"$HEALTH\" ;;\n\
        'import') printf '%b' \"$LISTED\" ;;\n\
        'import -N -o cachefile=none data') echo imported >> \"$CALLS\"; exit \"$REFUSES\" ;;\n\
        *) echo \"asked $*\" >&2; exit 2 ;;\n\
        esac\n";

    /// How `zpool import` lists a pool it found, in `state`.
    fn listed(state: &str) -> String {
        format!(
            "   pool: other\\n     id: 1\\n  state: ONLINE\\n\\n   pool: data\\n     id: 2\\n  \\
             state: {state}\\n status: One or more devices are missing.\\n"
        )
    }

    /// The import of the pool `data` run where `zpool` answers so: what it
    /// said, and whether it imported.
    fn run(imported: bool, listed: &str, refuses: bool, health: &str) -> (Output, bool) {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        for (name, script) in [("zpool", ZPOOL), ("sleep", "#!/bin/sh\n")] {
            let path = at.join(name);
            std::fs::write(&path, script).expect("written");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("executable");
        }
        let calls = at.join("calls");
        let script =
            super::import("data").replace(super::ZPOOL, &at.join("zpool").display().to_string());
        let output = Command::new("sh")
            .args(["-c", &script])
            .env("PATH", format!("{}:/usr/bin:/bin", at.display()))
            .env("IMPORTED", if imported { "1" } else { "" })
            .env("LISTED", listed)
            .env("REFUSES", if refuses { "1" } else { "0" })
            .env("HEALTH", health)
            .env("CALLS", &calls)
            .output()
            .expect("sh runs");
        (output, Path::new(&calls).exists())
    }

    #[test]
    fn a_pool_seen_whole_is_imported_once_and_one_imported_already_is_left_alone() {
        let (output, called) = run(false, &listed("ONLINE"), false, "ONLINE");
        assert!(output.status.success(), "{output:?}");
        assert!(called);
        assert!(output.stdout.is_empty(), "{output:?}");
        let (output, called) = run(true, "", false, "ONLINE");
        assert!(output.status.success(), "{output:?}");
        assert!(!called, "imported again");
    }

    #[test]
    fn a_pool_seen_without_a_disk_is_imported_after_its_wait_and_said_at_the_error_level() {
        let (output, called) = run(false, &listed("DEGRADED"), false, "DEGRADED");
        assert!(output.status.success(), "{output:?}");
        assert!(called);
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "<3>the pool data is imported DEGRADED: a disk of it is missing or failing\n"
        );
    }

    #[test]
    fn a_pool_not_seen_or_not_imported_fails_the_unit_and_says_so() {
        // Only another pool there: waited for, and failed.
        let (output, called) = run(false, "   pool: other\\n  state: ONLINE\\n", false, "");
        assert!(!output.status.success());
        assert!(!called);
        assert!(
            String::from_utf8_lossy(&output.stdout).starts_with("<3>the pool data is on no disk"),
            "{output:?}"
        );
        // Seen, and refused -- another machine's, which is never forced.
        let (output, called) = run(false, &listed("ONLINE"), true, "");
        assert!(!output.status.success());
        assert!(called);
        assert!(
            String::from_utf8_lossy(&output.stdout).starts_with("<3>the pool data is not imported"),
            "{output:?}"
        );
    }
}
