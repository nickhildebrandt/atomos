// SPDX-License-Identifier: Apache-2.0

//! `storage` — the image's half of the pools (Q-061).
//!
//! A pool is made by whoever has its disks in front of them -- the installer,
//! on the machine -- and found by its name: the label of its filesystem is the
//! pool's name. What the image holds is everything else: the tools to look at
//! a pool, and one mount unit per subvolume, at its own `mount` or where the
//! service that keeps its state on it keeps it (Q-093).
//!
//! ## What this module decides, and no configuration can
//!
//! - **A missing pool fails the mount, within seconds, and visibly.** Every
//!   mount waits ten seconds for its pool rather than the minute and a half
//!   systemd waits for a device by default: a machine whose data is not there
//!   is broken, and should look broken rather than slow (Q-061). A service that
//!   keeps its state there does not start without it.
//! - **Nothing on a pool is a device node or a way to more rights**: every
//!   mount is `nodev` and `nosuid`, through [`systemd::mount`].
//! - **No `/etc/fstab`** (master prompt D-30): mount units, named as systemd
//!   names them after their paths.
//!
//! A virtual machine's pools are made by the build, on the partitions its disk
//! has for them ([Q-114], Q-118): found by their names like an installation's,
//! and mounted the same way. A machine booted over the network has no pools
//! at all; the check step refuses them.
//!
//! **And `mounts`** (Q-114): a filesystem that exists already, found by its
//! UUID or its label -- a subvolume of it, for btrfs -- mounted the same way, on
//! every target. It is the one storage a machine without pools has, and it
//! needs nothing installed: the kernel finds the filesystem's type itself.
//!
//! **And the journal's** (Q-136): a machine with a pool keeps its journal on
//! the first one, in a subvolume of atomos's own, `atomos-journal`, made where
//! the pool is made -- mounted here with the pool's others, and `noexec` as
//! well, since nothing in the journal is run.
//!
//! **And its health** (V5, [health]): every pool is scrubbed once a month and
//! its devices' error counters are checked every day, each by a service of
//! atomos's own under the baseline, on the pool's first mount, started by a
//! timer -- and what either finds is in the journal, a unit that failed.
//!
//! [Q-114]: ../../../docs/QUESTIONS.md
//! [health]: ../../../docs/planning/health.md

use atomos_config::Config;
use atomos_config::schema::{Target, at, journal};
use atomos_modulekit::{Build, Error, Generated, Module, Place, Step};

use crate::apt::{self, Request};
use crate::systemd::{self, Mount};
use crate::systemfile;

/// The name the configuration and the build log use.
pub const ID: &str = "storage";

/// What a pool is looked at with: the claims ask `btrfs filesystem show`, and
/// a machine with a pool is one somebody will need to look at.
const PACKAGE: &str = "btrfs-progs";

/// The input a mount is under: `mount:/srv`, saying `<pool>\n<subvolume>`.
const MOUNT: &str = "mount:";

/// The input the journal's mount is under, saying the pool it is on: the
/// first, which keeps the journal in a subvolume of its own (Q-136).
const JOURNAL: &str = "journal";

/// The input the pool Caddy keeps the sites' certificates on is under.
const SITES: &str = "sites";

/// The step's input that names the pool PostgreSQL keeps its data on.
const POSTGRES: &str = "postgres";

/// The input a pool's health is looked after under: `health:<pool>`, saying
/// the pool's first mount, which the claims ask about the pool too.
const HEALTH: &str = "health:";

/// What looks at a pool.
const BTRFS: &str = "/usr/bin/btrfs";

/// The input a pool's top level is mounted under, for its backup's
/// snapshots: `top:<pool>`.
const TOP: &str = "top:";

/// The module.
#[derive(Debug)]
pub struct Storage;

impl Module for Storage {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        Ok(pools(config).into_iter().chain(found(config)).collect())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if step.inputs.keys().any(|key| key.starts_with(FOUND)) {
            return mount_what_is_found(step, build);
        }
        mount_the_pools(step, build)
    }
}

/// The input a mount by identity is under: `found:/srv/cache`, saying
/// `<device>\n<subvolume, or nothing>`.
const FOUND: &str = "found:";

/// The step that mounts the pools' subvolumes, on a machine whose pools are
/// made for it.
fn pools(config: &Config) -> Option<Step> {
    let storage = config.storage.as_ref()?;
    // An installation's pools are made by the installer, a virtual
    // machine's by the build (Q-114); a machine booted over the network has
    // none. Matched whole, so that a target to come is decided, not defaulted.
    match config.target_or_default() {
        Target::Installation | Target::Vm => {}
        Target::NetworkBoot => return None,
    }
    let mounted = storage.mounted(&config.apps);
    let first = mounted.first()?;
    let journal = config.journal_pool();
    let sites = config.sites_pool();
    let postgres = config.postgres_pool();
    let paths: Vec<&str> = mounted
        .iter()
        .map(|one| one.path.as_str())
        .chain(journal.map(|_| journal::DIRECTORY))
        .chain(sites.map(|_| atomos_config::schema::sites::DIRECTORY))
        .chain(postgres.map(|_| atomos_config::schema::postgres::DIRECTORY))
        .collect();
    let mut step = apt::installing(
        Step::new(
            ID,
            format!("Configure mounts: {}", paths.join(", ")),
            crate::limits::INSTALLS,
        ),
        [PACKAGE],
    )
    .declared("storage.pools.name", at(&first.pool.name));
    for one in &mounted {
        step = step.with(
            format!("{MOUNT}{}", one.path),
            format!("{}\n{}", one.pool.name.value, one.subvolume.name.value),
        );
    }
    if let Some(pool) = journal {
        step = step.with(JOURNAL, pool.name.value.clone());
    }
    if let Some(pool) = sites {
        step = step.with(SITES, pool.name.value.clone());
    }
    if let Some(pool) = postgres {
        step = step.with(POSTGRES, pool.name.value.clone());
    }
    for pool in &storage.pools {
        if let Some(first) = mounted.iter().find(|one| std::ptr::eq(one.pool, pool)) {
            step = step.with(format!("{HEALTH}{}", pool.name.value), first.path.clone());
        }
        if crate::backup::runs(config) {
            step = step.with(format!("{TOP}{}", pool.name.value), String::new());
        }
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
        let unit = format!("{}.mount", systemd::escaped_path(&mount.path.value));
        step = step
            .writes(Place::path(format!("{}/{unit}", systemd::DIRECTORY)))
            .writes(Place::path(format!(
                "{}/local-fs.target.wants/{unit}",
                systemd::DIRECTORY
            )))
            .writes(Place::path(format!(
                "{}/{}.device.d/10-atomos-patience.conf",
                systemd::DIRECTORY,
                systemd::escaped_path(&device)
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

/// Install what looks at a pool, and write a mount unit for each of its
/// subvolumes.
fn mount_the_pools(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    let mounts: Vec<(&str, &str, &str)> = step
        .inputs
        .iter()
        .filter_map(|(key, value)| {
            let path = key.strip_prefix(MOUNT)?;
            let (pool, subvolume) = value.split_once('\n')?;
            Some((path, pool, subvolume))
        })
        .collect();
    if mounts.is_empty() {
        return Err(Error::Unsupported {
            module: ID,
            problem: "a step with nothing to mount, which the planner does not produce".to_owned(),
        });
    }

    apt::install(
        build,
        &Request {
            packages: vec![PACKAGE.to_owned()],
        },
    )?;
    for (path, pool, subvolume) in mounts {
        systemd::mount(
            build.image,
            &Mount {
                what: format!("/dev/disk/by-label/{pool}"),
                path: path.to_owned(),
                kind: "btrfs".to_owned(),
                options: vec![format!("subvol=/{subvolume}")],
                because: format!("The subvolume {subvolume} of the pool {pool}"),
            },
        )?;
    }
    if let Some(pool) = step.inputs.get(JOURNAL) {
        systemd::mount(
            build.image,
            &Mount {
                what: format!("/dev/disk/by-label/{pool}"),
                path: journal::DIRECTORY.to_owned(),
                kind: "btrfs".to_owned(),
                options: vec![
                    format!("subvol=/{}", journal::SUBVOLUME),
                    "noexec".to_owned(),
                ],
                because: format!("The journal, in a subvolume of its own on the pool {pool}"),
            },
        )?;
    }
    if let Some(pool) = step.inputs.get(SITES) {
        use atomos_config::schema::sites;
        systemd::mount(
            build.image,
            &Mount {
                what: format!("/dev/disk/by-label/{pool}"),
                path: sites::DIRECTORY.to_owned(),
                kind: "btrfs".to_owned(),
                options: vec![format!("subvol=/{}", sites::SUBVOLUME), "noexec".to_owned()],
                because: format!(
                    "What Caddy is given for the sites, in a subvolume of its own on the pool \
                     {pool}"
                ),
            },
        )?;
    }
    for (key, path) in &step.inputs {
        if let Some(pool) = key.strip_prefix(HEALTH) {
            looked_after(build.image, pool, path)?;
            room_watched(build.image, pool, path)?;
        }
        if let Some(pool) = key.strip_prefix(TOP) {
            top_level(build.image, pool)?;
        }
    }
    if let Some(pool) = step.inputs.get(POSTGRES) {
        use atomos_config::schema::postgres;
        systemd::mount(
            build.image,
            &Mount {
                what: format!("/dev/disk/by-label/{pool}"),
                path: postgres::DIRECTORY.to_owned(),
                kind: "btrfs".to_owned(),
                options: vec![
                    format!("subvol=/{}", postgres::SUBVOLUME),
                    "noexec".to_owned(),
                ],
                because: format!(
                    "PostgreSQL's databases, in a subvolume of their own on the pool {pool}"
                ),
            },
        )?;
    }
    Ok(())
}

/// A pool's health: a scrub and a light balance every month and its devices'
/// error counters every day, each a service of atomos's own on the pool's
/// first mount, `path`, and a timer that starts it.
///
/// Each runs as a user of the moment, with no network but the local socket a
/// scrub tells its progress over. Both hold what the kernel asks of either,
/// `CAP_SYS_ADMIN` -- a device's information is not given without it -- and
/// override permissions, to open a mount point a service keeps as its own. A
/// scrub may write the pool where it is mounted, which one that repairs
/// needs, and so may a balance, which rewrites what it moves; the check reads
/// alone. The scrub runs in the idle I/O class, and yields to everything
/// else.
fn looked_after(image: &mut atomos_modulekit::Rootfs, pool: &str, path: &str) -> Result<(), Error> {
    use systemd::{Capability, Kind, Network, Restart, Service, Timer};

    let scrub = format!("atomos-scrub-{pool}");
    let mut service = Service::new(&scrub, format!("Scrub the pool {pool}"))
        .running(&[BTRFS, "scrub", "start", "-B", "-c", "3", path])
        .reaching(Network::Unix);
    service.kind = Kind::Oneshot;
    service.restart = Restart::Never;
    service.capabilities = vec![Capability::Administer, Capability::OverridePermissions];
    service.writable = vec![path.to_owned()];
    service.directories.state = vec!["btrfs".to_owned()];
    service.mounts = vec![path.to_owned()];
    systemd::install(image, &service)?;
    systemd::timer(
        image,
        &Timer {
            service: &scrub,
            description: &format!("Scrub the pool {pool} every month"),
            calendar: "monthly",
            spread: "1d",
        },
    )?;

    let errors = format!("atomos-device-errors-{pool}");
    let mut service = Service::new(
        &errors,
        format!("Check the error counters of the pool {pool}'s devices"),
    )
    .running(&[BTRFS, "device", "stats", "--check", path]);
    service.kind = Kind::Oneshot;
    service.restart = Restart::Never;
    service.capabilities = vec![Capability::Administer, Capability::OverridePermissions];
    service.mounts = vec![path.to_owned()];
    systemd::install(image, &service)?;
    systemd::timer(
        image,
        &Timer {
            service: &errors,
            description: &format!("Check the pool {pool}'s error counters every day"),
            calendar: "daily",
            spread: "1h",
        },
    )?;

    // A light balance: the chunks a tenth used or less, data and metadata,
    // rewritten into fewer, so that a pool does not say it is full with space
    // in half-empty chunks. On the eighth, a week after the scrub -- a balance
    // and a scrub each read the pool -- and before the disks' long self-test.
    let balance = format!("atomos-balance-{pool}");
    let mut service = Service::new(
        &balance,
        format!("Balance the pool {pool}'s emptiest chunks"),
    )
    .running(&[BTRFS, "balance", "start", "-dusage=10", "-musage=10", path]);
    service.kind = Kind::Oneshot;
    service.restart = Restart::Never;
    service.capabilities = vec![Capability::Administer, Capability::OverridePermissions];
    service.writable = vec![path.to_owned()];
    service.mounts = vec![path.to_owned()];
    systemd::install(image, &service)?;
    systemd::timer(
        image,
        &Timer {
            service: &balance,
            description: &format!("Balance the pool {pool}'s emptiest chunks every month"),
            calendar: "*-*-08 03:00:00",
            spread: "1d",
        },
    )
}

/// A pool's top level, mounted where its backup takes its snapshots: every
/// subvolume of it below, and a directory of atomos's beside them (V6). Not
/// `noexec` alone: as every mount of a pool's, `nodev` and `nosuid` as well.
/// And under directories root's alone: each subvolume is guarded where it is
/// mounted by the directories above it -- a service's state under
/// `/var/lib/private` -- and below the top level nothing but its own mode
/// would guard it.
fn top_level(image: &mut atomos_modulekit::Rootfs, pool: &str) -> Result<(), Error> {
    systemd::mount_privately(
        image,
        &Mount {
            what: format!("/dev/disk/by-label/{pool}"),
            path: format!("{}/{pool}", crate::backup::POOLS),
            kind: "btrfs".to_owned(),
            options: vec!["subvolid=5".to_owned(), "noexec".to_owned()],
            because: format!(
                "The top level of the pool {pool}, which its backup's snapshots are taken on"
            ),
        },
    )
}

/// How full a pool may get before it is said: nine tenths of what it can
/// hold (Q-296).
pub const FULL: u32 = 90;

/// A pool's room watched every day (Q-296): what btrfs estimates is free,
/// as its profile spends it, against what its devices hold -- and the check
/// failed, said at the journal's warning level, once nine tenths is used. A
/// pool fills slowly, and refuses writes when it is full.
fn room_watched(image: &mut atomos_modulekit::Rootfs, pool: &str, path: &str) -> Result<(), Error> {
    use systemd::{Capability, Kind, Restart, Service, Timer};

    let name = format!("atomos-pool-room-{pool}");
    let script = format!(
        "usage=$({BTRFS} filesystem usage -b {path}) && \
         size=$(printf '%s\\n' \"$usage\" | awk '/Device size:/ {{ print $3; exit }}') && \
         free=$(printf '%s\\n' \"$usage\" | awk '/Free \\(estimated\\):/ {{ print $3; exit }}') && \
         used=$(( (size - free) * 100 / size )) && \
         if [ \"$used\" -ge {FULL} ]; then echo \"<4>the pool {pool} is $used % full\"; exit 1; fi; \
         echo \"the pool {pool} is $used % full\""
    );
    let mut service = Service::new(&name, format!("Check how full the pool {pool} is"))
        .running(&["/bin/sh", "-c", &script]);
    service.kind = Kind::Oneshot;
    service.restart = Restart::Never;
    service.capabilities = vec![Capability::Administer, Capability::OverridePermissions];
    service.mounts = vec![path.to_owned()];
    systemd::install(image, &service)?;
    systemd::timer(
        image,
        &Timer {
            service: &name,
            description: &format!("Check how full the pool {pool} is every day"),
            calendar: "daily",
            spread: "1h",
        },
    )
}
