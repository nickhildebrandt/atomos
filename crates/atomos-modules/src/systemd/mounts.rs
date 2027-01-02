// SPDX-License-Identifier: Apache-2.0

//! The units that mount a filesystem at boot: a mount unit for each ZFS
//! dataset, and one in memory or of BPF -- how this project says where
//! something is mounted, as there is no `/etc/fstab`. Nothing found by its
//! UUID or its label is mounted: what outlives a start is a dataset of a
//! pool (D-20261229-1348).

use atomos_modulekit::effects::Place;
use atomos_modulekit::module::{Error, ModuleId};
use atomos_modulekit::rootfs::{Owner, Rootfs};
use atomos_programs::unit_name::{Mode, escaped};
use atomos_unit_file::written::{Part, literal};

use super::{DIRECTORY, ID, text_or_refusal, unit_of};
use crate::systemfile::SystemFile;

/// What every mount here has: nothing on it is a device node, and nothing on
/// it runs with more rights than whoever started it (§12). Not `noexec`: a
/// service may keep what it runs where it keeps its state.
const MOUNT_OPTIONS: &[&str] = &["nodev", "nosuid"];

/// How long a mount of nothing but itself -- memory, BPF -- may take once
/// it runs: such a mount is no wait, and one that takes longer is a broken
/// machine that should look like one -- in seconds, rather than after the
/// minute and a half systemd waits by default.
const MOUNT_PATIENCE: &str = "10s";

/// What a mount unit waits for, and how long.
#[derive(Clone, Copy)]
enum Waits<'a> {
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
    /// Where its key is loaded by an act, skipped -- never failed -- where
    /// the path named last, that act's [`Dataset::started`], is not there.
    For(&'a str, bool, &'a str, Option<&'a str>),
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
    /// Where its key is loaded by an act among [`Self::needs`]: the
    /// directory systemd makes for that act as it starts it, and never
    /// where that act's condition skipped it. The mount is skipped where
    /// it is not there (`ConditionPathExists=`, systemd.unit(5)) -- the key
    /// not loaded, the dataset never mounted; what requires the mount is
    /// skipped in turn by the unit module's rule ([`super::Keyed`]), but
    /// the services Q-499 keeps running on memory -- and not started where
    /// that act failed, as it requires it. None for a dataset of a plain
    /// pool.
    pub started: Option<String>,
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
/// [`Error::Unsupported`] for a path that is not absolute or has a `..`
/// part, a name that is no dataset of a pool, a unit it needs that is no
/// unit's name, a file that
/// holds it that is no absolute path of one, a line that is not one, or an
/// option a mount unit cannot list as given; [`Error::Tree`], naming the
/// unit or the place.
pub fn dataset(rootfs: &mut Rootfs, module: ModuleId, dataset: &Dataset) -> Result<(), Error> {
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the mount at {}: {problem}", dataset.path),
    };
    let named = mount_named(
        &dataset.path,
        [dataset.name.as_str(), dataset.because.as_str()],
    )
    .map_err(|problem| refused(atomos_error::said(&problem)))?;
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
    // One path, as an assertion and a condition take it: no space between
    // two, and no specifier systemd would expand.
    let one_path = |path: &str| {
        path.starts_with('/')
            && !path.contains(|character: char| character.is_whitespace() || character == '%')
    };
    if !one_path(&dataset.held) {
        return Err(refused(format!(
            "{:?} is no absolute path of one file that holds it",
            dataset.held
        )));
    }
    if let Some(started) = dataset.started.as_deref().filter(|path| !one_path(path)) {
        return Err(refused(format!(
            "{started:?} is no absolute path of the directory its key's act is started with"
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
    let waits = Waits::For(
        &needs,
        dataset.keyed,
        &dataset.held,
        dataset.started.as_deref(),
    );
    let unit = mount_text(
        &named,
        &dataset.because,
        (&dataset.name, "zfs"),
        &options.join(","),
        waits,
    )?;
    lay_place(rootfs, &named.0)?;
    mount_unit(rootfs, module, &named, unit)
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
/// [`Error::Unsupported`] for a path that is not absolute or has a `..`
/// part, a reason that is not one line, or a share of memory that is none
/// or more than all of it;
/// [`Error::Tree`], naming the unit.
pub fn in_memory(
    rootfs: &mut Rootfs,
    module: ModuleId,
    path: &str,
    share: u8,
    because: &str,
) -> Result<(), Error> {
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the mount at {path}: {problem}"),
    };
    let named =
        mount_named(path, [because]).map_err(|problem| refused(atomos_error::said(&problem)))?;
    if !(1..=100).contains(&share) {
        return Err(refused(format!(
            "{share}% is not a share of memory anything can be kept in"
        )));
    }
    // `%%`: a unit reads `%` as the start of a specifier.
    let unit = mount_text(
        &named,
        because,
        ("tmpfs", "tmpfs"),
        &format!("{},size={share}%%,mode=0700", MOUNT_OPTIONS.join(",")),
        Waits::Nothing,
    )?;
    mount_unit(rootfs, module, &named, unit)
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
/// [`Error::Unsupported`] for a path that is not absolute or has a `..`
/// part, or a reason that is not one line; [`Error::Tree`], naming the unit.
pub fn bpf(
    rootfs: &mut Rootfs,
    module: ModuleId,
    path: &str,
    owner: (u32, u32),
    because: &str,
) -> Result<(), Error> {
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the mount at {path}: {problem}"),
    };
    let named =
        mount_named(path, [because]).map_err(|problem| refused(atomos_error::said(&problem)))?;
    let (uid, gid) = owner;
    let unit = mount_text(
        &named,
        because,
        ("bpf", "bpf"),
        &format!(
            "{},noexec,mode=0750,uid={uid},gid={gid}",
            MOUNT_OPTIONS.join(",")
        ),
        Waits::Nothing,
    )?;
    mount_unit(rootfs, module, &named, unit)
}

/// The condition of a dataset's mount on the act that loads its key,
/// where one does: skipped where that act was not started
/// ([`Dataset::started`]).
fn keyed_by(about: &mut Part, started: Option<&str>) {
    if let Some(started) = started {
        about.directive("ConditionPathExists", started);
    }
}

atomos_error::error! {
    /// What a mount unit cannot say of a path and the lines beside it.
    #[derive(Debug)]
    enum Unmountable {
        /// A path that does not begin at the root.
        #[error("not an absolute path")]
        Relative,
        /// A path with a `..` part, which systemd names no unit after.
        #[error("a path with a `..` part, which no unit is named after")]
        Climbing,
        /// A line systemd would read back as something else.
        #[error("{0:?} cannot be one line of a unit")]
        Line(String),
    }
}

/// Where a mount at `path` is, as systemd writes it -- no empty part, no `.`
/// -- and its unit's name, as `systemd-escape --path` writes it: systemd
/// refuses a mount whose `Where=` is not the path its name says.
///
/// # Errors
///
/// [`Unmountable`] for a path that is not absolute, one with a `..` part,
/// or a line, the path among them, that is not one.
fn mount_named<'a>(
    path: &'a str,
    lines: impl IntoIterator<Item = &'a str>,
) -> Result<(String, String), Unmountable> {
    if !path.starts_with('/') {
        return Err(Unmountable::Relative);
    }
    let Some(escaped) = escaped(path, Mode::Path) else {
        return Err(Unmountable::Climbing);
    };
    // systemd takes a value to the end of its line, trims it, joins a line
    // ending in a backslash onto the next, and reads `%` as a specifier: a
    // value with any of those is read back as something else.
    if let Some(line) = std::iter::once(path).chain(lines).find(|line| {
        line.chars().any(char::is_control)
            || line.contains('%')
            || line.trim() != *line
            || line.ends_with('\\')
    }) {
        return Err(Unmountable::Line(line.to_owned()));
    }
    let canonical = format!(
        "/{}",
        path.split('/')
            .filter(|part| !part.is_empty() && *part != ".")
            .collect::<Vec<_>>()
            .join("/")
    );
    Ok((canonical, format!("{escaped}.mount")))
}

/// The text of the unit that mounts `what` at the place `named`
/// ([`mount_named`]), with the options `options`, waiting as `waits` says.
fn mount_text(
    (canonical, _): &(String, String),
    because: &str,
    (what, kind): (&str, &str),
    options: &str,
    waits: Waits<'_>,
) -> Result<String, Error> {
    let mut about = Part::new("Unit");
    about.directive("Description", because);
    match waits {
        Waits::Nothing => {
            about.directive("JobRunningTimeoutSec", MOUNT_PATIENCE);
        }
        // Not from when it is asked for: the import before it waits for the
        // pool's disks, and a key for whoever types the vault's passphrase.
        // Held where the pool lost it: its act's fact of that there.
        Waits::For(units, false, held, started) => {
            outside_setup(&mut about);
            about.directive("Requires", units).directive("After", units);
            keyed_by(&mut about, started);
            about.directive("AssertPathExists", format!("!{held}"));
        }
        // Stopped before the machine's own filesystems are, as every mount
        // is; not ordered before them.
        Waits::For(units, true, held, started) => {
            outside_setup(&mut about);
            about
                .directive("DefaultDependencies", "no")
                .directive("Requires", units)
                .directive("After", format!("local-fs-pre.target {units}"))
                .directive("Conflicts", "umount.target")
                .directive("Before", "umount.target");
            keyed_by(&mut about, started);
            about.directive("AssertPathExists", format!("!{held}"));
        }
    }
    let mut mounted = Part::new("Mount");
    mounted
        .directive("What", what)
        .directive("Where", canonical)
        .directive("Type", kind)
        .directive("Options", options);
    match waits {
        Waits::For(..) => {
            mounted.directive("TimeoutSec", DATASET_PATIENCE);
        }
        Waits::Nothing => {}
    }
    let mut install = Part::new("Install");
    install.directive("WantedBy", "local-fs.target");
    text_or_refusal(
        &unit_of([about, mounted, install]),
        &format!("the mount at {canonical}"),
    )
}

/// Write the unit `text` that mounts at the place `named` ([`mount_named`]),
/// and enable it for the local filesystems.
fn mount_unit(
    rootfs: &mut Rootfs,
    module: ModuleId,
    (path, name): &(String, String),
    text: String,
) -> Result<(), Error> {
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{name}"),
            contents: text,
            because: format!("the mount at {path}"),
        },
    )?;
    super::enable_own(
        rootfs,
        module,
        (
            &format!("{DIRECTORY}/local-fs.target.wants/{name}"),
            &format!("../{name}"),
        ),
        format!("enabling {name}"),
    )
}

/// The line that keeps a dataset's mount from starting in atomos Setup,
/// where no pool is imported ([`super::outside_setup`]), said in `part`:
/// every unit of a pool's is kept from starting there alike.
fn outside_setup(part: &mut Part) {
    let (directive, value) = super::outside_setup();
    part.directive(directive, literal(&value));
}

/// The place a dataset's mount at `path` covers, where it lies beside
/// `/var`: laid in the image, so that the first start makes no directory
/// there, and a mount that failed leaves the image's empty directory, not
/// the overlay's writable layer, to what is written into it. `None` below
/// `/var`, which every start writes (decision 0094), and for a path no mount
/// unit can say -- not absolute, with a `..` part, or not one line -- which
/// [`dataset`] refuses.
#[must_use]
pub fn laid_place(path: &str) -> Option<String> {
    let (canonical, _) = mount_named(path, []).ok()?;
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

/// What [`dataset`], [`in_memory`] and [`bpf`] write for a mount at `path`:
/// its unit, and the link that enables it -- what a step says it writes, one
/// that runs no program among them (Q-106). Nothing for a path no mount is
/// at ([`mount_named`]), which they refuse.
pub(crate) fn written_by_a_mount(path: &str) -> Option<[Place; 2]> {
    let (_, name) = mount_named(path, []).ok()?;
    Some([
        Place::path(format!("{DIRECTORY}/{name}")),
        Place::path(format!("{DIRECTORY}/local-fs.target.wants/{name}")),
    ])
}
