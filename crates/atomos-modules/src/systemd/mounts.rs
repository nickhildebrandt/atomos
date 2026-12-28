// SPDX-License-Identifier: Apache-2.0

//! The units that mount a filesystem at boot: a mount unit for each
//! filesystem the configuration names, a ZFS dataset's, a mount held for a
//! service, and one in memory -- how this project says where something is
//! mounted, as there is no `/etc/fstab`.

// The name systemd insists a unit for this path has: the schema's, which
// refuses a mount point it cannot name a unit after before anything is built.
use atomos_config::schema::mounts::escaped_path;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::{Error, ModuleId};
use atomos_modulekit::rootfs::{Owner, Rootfs};
use atomos_unit_file::written::{Part, literal};

use super::{DIRECTORY, ID, text_or_refusal, unit_of};
use crate::systemfile::SystemFile;

/// A filesystem mounted at boot: a mount unit, which is how this project says
/// where something is mounted -- there is no `/etc/fstab` (master prompt D-30).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// What is mounted, as a path the kernel's devices appear under:
    /// `/dev/disk/by-label/data`.
    pub what: String,
    /// Where: an absolute path, which also names the unit.
    pub path: String,
    /// The filesystem: `btrfs` -- or nothing, for the kernel to find out
    /// from the filesystem itself.
    pub kind: String,
    /// Its options, beside the ones every mount here has.
    pub options: Vec<String>,
    /// Why, in one line, for the unit's description and the build log.
    pub because: String,
}

/// What every mount here has: nothing on it is a device node, and nothing on
/// it runs with more rights than whoever started it (§12). Not `noexec`: a
/// service may keep what it runs where it keeps its state.
const MOUNT_OPTIONS: &[&str] = &["nodev", "nosuid"];

/// How long a mount's device is waited for once udev has been told of every
/// device there is (Q-061), and how long a mount of memory may take once it
/// runs. A missing pool is a broken machine and should look like one -- in
/// seconds, rather than after the minute and a half systemd waits for a
/// device by default, which is a boot somebody sits out rather than one
/// somebody reports.
const MOUNT_PATIENCE: &str = "10s";

/// What a device's wait is ordered after, so that it counts from there:
/// udev's coldplug, which tells udev of every device the kernel found
/// before it ran -- the earliest a label or a UUID can be linked. A device
/// job has no ordering of its own, so without it the job runs from the
/// boot's transaction, before udev runs at all, and so does every timeout
/// counted on it -- the device's `JobRunningTimeoutSec=` and the mount's
/// `JobTimeoutSec=` alike: on a machine that came up slowly the mount's ran
/// out 0.9 s after the coldplug began, the disk there and never linked in
/// time (the effect stage, d81f3e026, 2026-12-21: queued at 15.2 s,
/// coldplug at 24.6 s, timed out at 25.5 s). Ordered after it, the job
/// waits until the coldplug has run and only then starts its time. The
/// pools' imports wait after it the same way (`storage`).
const DEVICES_TOLD: &str = "systemd-udev-trigger.service";

/// Write a mount unit and enable it for the local filesystems, and lay its
/// place ([`laid_place`]).
///
/// # Errors
///
/// [`Error::Unsupported`] for a path that is not absolute, something mounted
/// that is not a device, a line that is not one, or an option a mount unit
/// cannot list as given; [`Error::Tree`], naming the unit or the place.
pub fn mount(rootfs: &mut Rootfs, module: ModuleId, mount: &Mount) -> Result<(), Error> {
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the mount at {}: {problem}", mount.path),
    };
    if let Some(problem) = unmountable(
        &mount.path,
        [
            mount.what.as_str(),
            mount.kind.as_str(),
            mount.because.as_str(),
        ],
    ) {
        return Err(refused(problem));
    }
    if !mount.what.starts_with("/dev/") {
        return Err(refused(format!(
            "{:?} is not a device: what is mounted here is a filesystem found by its UUID or its label",
            mount.what
        )));
    }
    if let Some(option) = mount
        .options
        .iter()
        .find(|option| option.is_empty() || option.contains([',', ' ', '%']))
    {
        return Err(refused(format!("{option:?} is not one mount option")));
    }

    let mut options: Vec<&str> = MOUNT_OPTIONS.to_vec();
    options.extend(mount.options.iter().map(String::as_str));
    // Both texts said before anything is written.
    let unit = mount_text(
        &mount.path,
        &mount.because,
        (&mount.what, &mount.kind),
        &options.join(","),
        Waits::OnItsDevice,
    )?;
    // The device's wait, from udev's coldplug: the mount waits for nothing
    // else, so it is the mount's too.
    let device = format!("{}.device", escaped_path(&mount.what));
    let mut patience = Part::new("Unit");
    patience
        .directive("After", DEVICES_TOLD)
        .directive("JobRunningTimeoutSec", MOUNT_PATIENCE);
    let patience = text_or_refusal(
        &unit_of([patience]),
        &format!("the mount at {}", mount.path),
    )?;
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{device}.d/10-atomos-patience.conf"),
            contents: patience,
            because: format!("how long {} is waited for", mount.what),
        },
    )?;
    lay_place(rootfs, &mount.path)?;
    mount_unit(rootfs, module, &mount.path, unit, Waits::OnItsDevice).map(drop)
}

/// What a mount unit waits for, and how long.
#[derive(Clone, Copy)]
enum Waits<'a> {
    /// Its device, [`MOUNT_PATIENCE`] from udev's coldplug ([`DEVICES_TOLD`]),
    /// which the device's own wait bounds.
    OnItsDevice,
    /// Nothing but itself: memory, [`MOUNT_PATIENCE`] from when it runs.
    Nothing,
    /// These units, apart by spaces, each required and waited for; then the
    /// mount, [`DATASET_PATIENCE`] at most -- and, where it waits for a key,
    /// none of a mount's default dependencies, which would order it before
    /// the local filesystems are said to be mounted. Held where the file
    /// named last is there -- the fact the pool's act lays of a dataset it
    /// lost, or did not make below one lost ([`Dataset::held`]): the mount
    /// asserts that it is not there, and a failed assertion fails its start
    /// job alone -- what requires it is not started -- and never the unit,
    /// which the check of a boot's assessment would count (systemd.unit(5)).
    For(&'a str, bool, &'a str),
    /// The unit that makes what is mounted, bound to and waited for, the
    /// mount [`DATASET_PATIENCE`] at most; never among the local
    /// filesystems, enabled by nothing, and taken away once nothing needs
    /// it -- before that unit is stopped.
    While(&'a str),
}

/// A ZFS dataset mounted at boot (decision 0054): `mountpoint=legacy`, so
/// that the unit, not ZFS, says where -- once what it needs has started: the
/// pool imported, its key loaded -- and never where its pool lost it
/// ([`Dataset::held`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dataset {
    /// The dataset, as ZFS names it: `data/srv`.
    pub name: String,
    /// Where: an absolute path, which also names the unit.
    pub path: String,
    /// Its options, beside the ones every mount here has.
    pub options: Vec<String>,
    /// The units it cannot be mounted without, each required and waited
    /// for: the pool's import, and its key's.
    pub needs: Vec<String>,
    /// Whether it waits for a key, which the keyring gives once the machine
    /// has started what it starts first: then it is not among the local
    /// filesystems everything else waits for, which would wait for the
    /// keyring that waits for them. A service that keeps its state there
    /// waits for it all the same.
    pub keyed: bool,
    /// The file whose presence holds it, not mounted: the fact its pool's
    /// act lays where the pool lost it (`atomos_pools_model::datasets::held`).
    pub held: String,
    /// Why, in one line, for the unit's description and the build log.
    pub because: String,
}

/// How long the mount of a dataset may take, once what it needs has
/// started: the import waited for the pool's disks, and a mount of what is
/// imported is no wait.
const DATASET_PATIENCE: &str = "10s";

/// Write a mount unit for a ZFS dataset, `Type=zfs` and the dataset as what
/// is mounted, and enable it for the local filesystems, and lay its place
/// ([`laid_place`]).
///
/// # Errors
///
/// [`Error::Unsupported`] for a path that is not absolute, a name that is no
/// dataset of a pool, a unit it needs that is no unit's name, a file that
/// holds it that is no absolute path of one, a line that is not one, or an
/// option a mount unit cannot list as given; [`Error::Tree`], naming the
/// unit or the place.
pub fn dataset(rootfs: &mut Rootfs, module: ModuleId, dataset: &Dataset) -> Result<(), Error> {
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the mount at {}: {problem}", dataset.path),
    };
    if let Some(problem) = unmountable(
        &dataset.path,
        [dataset.name.as_str(), dataset.because.as_str()],
    ) {
        return Err(refused(problem));
    }
    if !is_dataset(&dataset.name) {
        return Err(refused(format!(
            "{:?} is not a dataset of a pool: what is mounted here is <pool>/<name>",
            dataset.name
        )));
    }
    if dataset.needs.is_empty() {
        return Err(refused(
            "a dataset is mounted once its pool is imported, and no unit is named that imports \
             it"
            .to_owned(),
        ));
    }
    if let Some(unit) = dataset.needs.iter().find(|unit| !is_unit(unit)) {
        return Err(refused(format!("{unit:?} is not a unit's name")));
    }
    // One path, as an assertion takes it: no space between two, and no
    // specifier systemd would expand.
    if !dataset.held.starts_with('/')
        || dataset
            .held
            .contains(|character: char| character.is_whitespace() || character == '%')
    {
        return Err(refused(format!(
            "{:?} is no absolute path of one file that holds it",
            dataset.held
        )));
    }
    if let Some(option) = dataset
        .options
        .iter()
        .find(|option| option.is_empty() || option.contains([',', ' ', '%']))
    {
        return Err(refused(format!("{option:?} is not one mount option")));
    }
    let mut options: Vec<&str> = MOUNT_OPTIONS.to_vec();
    options.extend(dataset.options.iter().map(String::as_str));
    let needs = dataset.needs.join(" ");
    let waits = Waits::For(&needs, dataset.keyed, &dataset.held);
    let unit = mount_text(
        &dataset.path,
        &dataset.because,
        (&dataset.name, "zfs"),
        &options.join(","),
        waits,
    )?;
    lay_place(rootfs, &dataset.path)?;
    mount_unit(rootfs, module, &dataset.path, unit, waits).map(drop)
}

/// Whether `name` is a dataset of a pool as ZFS names one: `data/srv`.
fn is_dataset(name: &str) -> bool {
    name.split_once('/').is_some_and(|(pool, rest)| {
        !pool.is_empty()
            && !rest.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b))
            && !name.split('/').any(str::is_empty)
    })
}

/// A ZFS dataset, or a snapshot of one, mounted for as long as a service
/// needs it and no longer (M19.6): mounted by systemd, where every process
/// of the machine's sees it -- the one that needs it among them, which then
/// needs no power to mount -- once the unit that makes what is mounted has
/// started; taken away as soon as nothing that needs it runs, before that
/// unit is stopped. Below a directory root's alone, which systemd makes so:
/// below the place, each file is guarded by its own mode alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// What is mounted, as ZFS names it: `data/srv@atomos-backup`, or
    /// `data/atomos-restore-check`.
    pub name: String,
    /// Where: an absolute path, which also names the unit.
    pub path: String,
    /// Its options, beside the ones every mount here has.
    pub options: Vec<String>,
    /// The unit that makes what is mounted, and lets it go once it is
    /// stopped.
    pub holder: String,
    /// Why, in one line, for the unit's description and the build log.
    pub because: String,
}

/// Write the mount unit of a [`Held`] dataset or snapshot, and say its name:
/// what a service that needs it requires.
///
/// # Errors
///
/// [`Error::Unsupported`] for a path that is not absolute, a name that is
/// neither a dataset of a pool nor a snapshot of one, a holder that is no
/// unit's name, a line that is not one, or an option a mount unit cannot
/// list as given; [`Error::Tree`], naming the unit.
pub fn held(rootfs: &mut Rootfs, module: ModuleId, held: &Held) -> Result<String, Error> {
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the mount at {}: {problem}", held.path),
    };
    if let Some(problem) = unmountable(&held.path, [held.name.as_str(), held.because.as_str()]) {
        return Err(refused(problem));
    }
    let (dataset, snapshot) = held.name.split_once('@').unwrap_or((&held.name, "x"));
    if !is_dataset(dataset)
        || snapshot.is_empty()
        || !snapshot
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
    {
        return Err(refused(format!(
            "{:?} is neither a dataset of a pool nor a snapshot of one: what is mounted here \
             is <pool>/<name>, or <pool>/<name>@<snapshot>",
            held.name
        )));
    }
    if !is_unit(&held.holder) {
        return Err(refused(format!("{:?} is not a unit's name", held.holder)));
    }
    if let Some(option) = held
        .options
        .iter()
        .find(|option| option.is_empty() || option.contains([',', ' ', '%']))
    {
        return Err(refused(format!("{option:?} is not one mount option")));
    }
    let mut options: Vec<&str> = MOUNT_OPTIONS.to_vec();
    options.extend(held.options.iter().map(String::as_str));
    let waits = Waits::While(&held.holder);
    let unit = mount_text(
        &held.path,
        &held.because,
        (&held.name, "zfs"),
        &options.join(","),
        waits,
    )?;
    mount_unit(rootfs, module, &held.path, unit, waits)
}

/// Whether `unit` is a unit's name as one is written in another's
/// dependencies: `atomos-pool-import-data.service`.
fn is_unit(unit: &str) -> bool {
    !unit.is_empty()
        && unit.contains('.')
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@\\:".contains(&b))
}

/// A file system in memory of its own at `path`, of `share` percent of the
/// machine's memory at most, mounted at boot and for the boot (Q-229): what
/// a service keeps there is bounded, and nobody else's -- where on the
/// writable layer it is everybody's.
///
/// Root's, and nobody else's but the service whose directory systemd makes
/// of it.
///
/// # Errors
///
/// [`Error::Unsupported`] for a path that is not absolute, a reason that is
/// not one line, or a share of memory that is none or more than all of it;
/// [`Error::Tree`], naming the unit.
pub fn in_memory(
    rootfs: &mut Rootfs,
    module: ModuleId,
    path: &str,
    share: u8,
    because: &str,
) -> Result<(), Error> {
    let problem = unmountable(path, [because]).or_else(|| {
        (!(1..=100).contains(&share))
            .then(|| format!("{share}% is not a share of memory anything can be kept in"))
    });
    if let Some(problem) = problem {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the mount at {path}: {problem}"),
        });
    }
    // `%%`: a unit reads `%` as the start of a specifier.
    let unit = mount_text(
        path,
        because,
        ("tmpfs", "tmpfs"),
        &format!("{},size={share}%%,mode=0700", MOUNT_OPTIONS.join(",")),
        Waits::Nothing,
    )?;
    mount_unit(rootfs, module, path, unit, Waits::Nothing).map(drop)
}

/// A BPF file system of its own at `path`, mounted at boot and for the boot
/// (decision 0086): what a program pins there -- the program, its tables,
/// its links -- outlives the process that pinned it, and is reached by its
/// path as a file is, under the file's mode and owner. The file system is
/// `owner`'s, a user's and a group's id, and nobody else's (`mode=0750`): its
/// group may pass through to what is handed it by a file's own mode, and
/// nothing on it is a device, set-user-id or run.
///
/// # Errors
///
/// [`Error::Unsupported`] for a path that is not absolute or a reason that is
/// not one line; [`Error::Tree`], naming the unit.
pub fn bpf(
    rootfs: &mut Rootfs,
    module: ModuleId,
    path: &str,
    owner: (u32, u32),
    because: &str,
) -> Result<(), Error> {
    if let Some(problem) = unmountable(path, [because]) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the mount at {path}: {problem}"),
        });
    }
    let (uid, gid) = owner;
    let unit = mount_text(
        path,
        because,
        ("bpf", "bpf"),
        &format!(
            "{},noexec,mode=0750,uid={uid},gid={gid}",
            MOUNT_OPTIONS.join(",")
        ),
        Waits::Nothing,
    )?;
    mount_unit(rootfs, module, path, unit, Waits::Nothing).map(drop)
}

/// What a mount unit cannot say of `path` and the lines beside it, if
/// anything.
fn unmountable<'a>(path: &'a str, lines: impl IntoIterator<Item = &'a str>) -> Option<String> {
    if !path.starts_with('/') || path.split('/').any(|part| part == "..") {
        return Some("not an absolute path".to_owned());
    }
    // systemd takes a value to the end of its line, trims it, joins a line
    // ending in a backslash onto the next, and reads `%` as a specifier: a
    // value with any of those is read back as something else.
    std::iter::once(path)
        .chain(lines)
        .find(|line| {
            line.chars().any(char::is_control)
                || line.contains('%')
                || line.trim() != *line
                || line.ends_with('\\')
        })
        .map(|line| format!("{line:?} cannot be one line of a unit"))
}

/// The text of the unit that mounts `what` at `path`, with the options
/// `options`, waiting as `waits` says.
fn mount_text(
    path: &str,
    because: &str,
    (what, kind): (&str, &str),
    options: &str,
    waits: Waits<'_>,
) -> Result<String, Error> {
    let (canonical, _) = mount_named(path);
    let mut about = Part::new("Unit");
    about.directive("Description", because);
    match waits {
        Waits::OnItsDevice => {}
        Waits::Nothing => {
            about.directive("JobRunningTimeoutSec", MOUNT_PATIENCE);
        }
        // Bound to what makes it, after it; stopped before it, once nothing
        // needs it, and at the machine's stop.
        Waits::While(holder) => {
            about
                .directive("DefaultDependencies", "no")
                .directive("BindsTo", holder)
                .directive("After", format!("local-fs-pre.target {holder}"))
                .directive("StopWhenUnneeded", "yes")
                .directive("Conflicts", "umount.target")
                .directive("Before", "umount.target");
        }
        // Not from when it is asked for: the import before it waits for the
        // pool's disks, and a key for whoever types the vault's passphrase.
        // Held where the pool lost it: its act's fact of that there.
        Waits::For(units, false, held) => {
            outside_setup(&mut about);
            about
                .directive("Requires", units)
                .directive("After", units)
                .directive("AssertPathExists", format!("!{held}"));
        }
        // Stopped before the machine's own filesystems are, as every mount
        // is; not ordered before them.
        Waits::For(units, true, held) => {
            outside_setup(&mut about);
            about
                .directive("DefaultDependencies", "no")
                .directive("Requires", units)
                .directive("After", format!("local-fs-pre.target {units}"))
                .directive("Conflicts", "umount.target")
                .directive("Before", "umount.target")
                .directive("AssertPathExists", format!("!{held}"));
        }
    }
    let mut mounted = Part::new("Mount");
    mounted
        .directive("What", what)
        .directive("Where", canonical);
    if !kind.is_empty() {
        mounted.directive("Type", kind);
    }
    mounted.directive("Options", options);
    match waits {
        Waits::For(..) => {
            mounted.directive("TimeoutSec", DATASET_PATIENCE);
        }
        // The directories above the place root's alone.
        Waits::While(_) => {
            mounted
                .directive("DirectoryMode", "0700")
                .directive("TimeoutSec", DATASET_PATIENCE);
        }
        Waits::OnItsDevice | Waits::Nothing => {}
    }
    match waits {
        // Enabled by nothing: started by what needs it.
        Waits::While(_) => {
            text_or_refusal(&unit_of([about, mounted]), &format!("the mount at {path}"))
        }
        Waits::OnItsDevice | Waits::Nothing | Waits::For(..) => {
            let mut install = Part::new("Install");
            install.directive("WantedBy", "local-fs.target");
            text_or_refusal(
                &unit_of([about, mounted, install]),
                &format!("the mount at {path}"),
            )
        }
    }
}

/// Write the unit `text` that mounts at `path` and, unless it is held for
/// what needs it (`waits`), enable it for the local filesystems; say its
/// name.
fn mount_unit(
    rootfs: &mut Rootfs,
    module: ModuleId,
    path: &str,
    text: String,
    waits: Waits<'_>,
) -> Result<String, Error> {
    let (_, name) = mount_named(path);
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{name}"),
            contents: text,
            because: format!("the mount at {path}"),
        },
    )?;
    if !matches!(waits, Waits::While(_)) {
        super::enable_own(
            rootfs,
            module,
            (
                &format!("{DIRECTORY}/local-fs.target.wants/{name}"),
                &format!("../{name}"),
            ),
            format!("enabling {name}"),
        )?;
    }
    Ok(name)
}

/// The line that keeps a dataset's mount from starting in atomos Setup,
/// where no pool is imported ([`super::outside_setup`]), said in `part`:
/// every unit of a pool's is kept from starting there alike.
fn outside_setup(part: &mut Part) {
    let (directive, value) = super::outside_setup();
    part.directive(directive, literal(&value));
}

/// The path a mount at `path` is at as systemd writes it -- no empty part,
/// no `.` -- and its unit's name: systemd refuses a mount whose `Where=` is
/// not the path its name says.
fn mount_named(path: &str) -> (String, String) {
    let canonical = format!(
        "/{}",
        path.split('/')
            .filter(|part| !part.is_empty() && *part != ".")
            .collect::<Vec<_>>()
            .join("/")
    );
    let name = format!("{}.mount", escaped_path(&canonical));
    (canonical, name)
}

/// The place a configured mount at `path` covers, where it lies beside
/// `/var`: laid in the image, so that the first start makes no directory
/// there, and a mount that failed leaves the image's empty directory, not
/// the overlay's writable layer, to what is written into it. `None` below
/// `/var`, which every start writes (decision 0094).
#[must_use]
pub fn laid_place(path: &str) -> Option<String> {
    let (canonical, _) = mount_named(path);
    let below_var = canonical
        .strip_prefix(atomos_config::state::WRITTEN)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    (!below_var).then_some(canonical)
}

/// Lay [`laid_place`] of a mount at `path` in the image, an empty directory
/// root's, open to read -- or the directory a module laid there already, as
/// it is.
fn lay_place(rootfs: &mut Rootfs, path: &str) -> Result<(), Error> {
    let Some(place) = laid_place(path) else {
        return Ok(());
    };
    let laid = rootfs.directory(&place, 0o755, Owner::ROOT);
    laid.map_err(|source| Error::tree(ID, format!("laying the mount's place {place}"), source))
}

/// What [`in_memory`] and [`bpf`] write for a mount at `path`: its unit,
/// and the link that enables it -- what a step that runs no program says it
/// writes (Q-106).
pub(crate) fn written_at_boot(path: &str) -> [Place; 2] {
    let (_, name) = mount_named(path);
    [
        Place::path(format!("{DIRECTORY}/{name}")),
        Place::path(format!("{DIRECTORY}/local-fs.target.wants/{name}")),
    ]
}
