// SPDX-License-Identifier: Apache-2.0

//! The sandbox proven on this machine by doing it once (M15.54, build-host
//! B2): every step a run takes, in its order, through the functions a run
//! uses -- with an empty tree and no program -- and, where one fails, which
//! it was, what the kernel answered and what on this machine is known to
//! answer so.
//!
//! A list of file-system magic numbers, kernel versions and switches is a
//! model of the kernel, and models drift; Q-318 asks for capabilities, not
//! versions. So the verdict is the kernel's own, given to the real set-up:
//! [`Sandbox::probe`](super::Sandbox::probe) runs it, and this module names
//! its steps, carries the failing one from the process that met it to the
//! build ([`record`], [`recorded`]), measures what a run cannot fail on but
//! relies on (the work file system's timestamps, [`granularity`]), and
//! explains a failure from the causes known to produce it (`causes`).
//! Versions appear only there, in what a failure is explained by, never in
//! what decides it.

use std::path::Path;
use std::time::Duration;

use atomos_error::said;
use atomos_syscall_process::Errno;

use super::steps::refusing_namespaces;
use super::{Error, Heard, Mapping};

/// A step of a run of the sandbox, in the order a run first takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    /// This process can have the sandbox's ids mapped at all:
    /// `no_new_privs` unset, `newuidmap` and `newgidmap` installed.
    Ids,
    /// The work file system's change times fine enough for the guard of
    /// the layer below the programs (M15.6), measured before every run.
    Timestamps,
    /// The sandbox's own processes started and spoken to: its warden, before
    /// the tree is written out, and the helper of each run after it.
    Started,
    /// The tree written out beside the layers: this process's own work in
    /// the sandbox's directory.
    Tree,
    /// `unshare(2)` of the user, mount, UTS, PID, IPC and network
    /// namespaces.
    Namespaces,
    /// `newuidmap` and `newgidmap`'s verdict on the range, and the
    /// supplementary groups left.
    Mapping,
    /// The sandbox told to go on, and handed its commands.
    Told,
    /// A part of the sandbox inside its namespaces that ended without naming
    /// its step: somewhere after the mapping, which it is known to follow,
    /// and before the programs.
    Inside,
    /// A `user.` and a `security.capability` attribute set on the file
    /// system the upper layer is on.
    Attributes,
    /// The namespace's mount table made its own (`MS_PRIVATE`).
    Mounts,
    /// The overlay with `userxattr` and `volatile` mounted over the tree.
    Overlay,
    /// The sandbox's own empty, read-only `/sys`.
    System,
    /// The sandbox's own `/dev`: a tmpfs, the devices bound, `devpts`,
    /// `/dev/shm`.
    Devices,
    /// A `user.` attribute set on the sandbox's own tmpfs: Linux 6.6's,
    /// which the build's upper layer needs (Q-308).
    MemoryAttributes,
    /// The build's packages bound into the tree.
    Packages,
    /// The programs' own PID and mount namespaces, `unshare(2)` again, by
    /// the processes that start them.
    Isolated,
    /// A fresh `/proc` for the programs' PID namespace.
    Proc,
    /// The tree made the root (`pivot_root(2)`), the old one let go.
    Root,
    /// The machine named as the image names it.
    Name,
    /// The capabilities, another user namespace and new privileges taken
    /// from the programs.
    Withheld,
    /// The programs put under `AppArmor`'s `atomos-sandboxed` profile,
    /// where atomos runs under its own.
    Confined,
    /// The tree handed back by the sandbox once the programs ended.
    HandedBack,
    /// What the programs changed read back by this process, and the layer
    /// below them held to what it was.
    ReadBack,
}

impl Step {
    /// Every step, in the order a run first takes them.
    pub const ALL: [Self; 23] = [
        Self::Ids,
        Self::Timestamps,
        Self::Started,
        Self::Tree,
        Self::Namespaces,
        Self::Mapping,
        Self::Told,
        Self::Inside,
        Self::Attributes,
        Self::Mounts,
        Self::Overlay,
        Self::System,
        Self::Devices,
        Self::MemoryAttributes,
        Self::Packages,
        Self::Isolated,
        Self::Proc,
        Self::Root,
        Self::Name,
        Self::Withheld,
        Self::Confined,
        Self::HandedBack,
        Self::ReadBack,
    ];

    /// Its name, as the report and the record say it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Ids => "ids",
            Self::Timestamps => "timestamps",
            Self::Started => "started",
            Self::Tree => "tree",
            Self::Namespaces => "namespaces",
            Self::Mapping => "mapping",
            Self::Told => "commands",
            Self::Inside => "inside",
            Self::Attributes => "attributes",
            Self::Mounts => "mounts",
            Self::Overlay => "overlay",
            Self::System => "sys",
            Self::Devices => "dev",
            Self::MemoryAttributes => "tmpfs-attributes",
            Self::Packages => "packages",
            Self::Isolated => "program-namespaces",
            Self::Proc => "proc",
            Self::Root => "pivot-root",
            Self::Name => "hostname",
            Self::Withheld => "capabilities",
            Self::Confined => "apparmor",
            Self::HandedBack => "hand-back",
            Self::ReadBack => "read-back",
        }
    }

    /// The step a name is, as [`Self::word`] says it.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|step| step.word() == word)
    }

    /// Whether a failure here says only that this process cannot have the
    /// sandbox's ids mapped -- a range, `newuidmap`, `no_new_privs` -- under
    /// which a build still finishes from the cache (decision 0055): the
    /// requirement `build.subordinate-ids`, not `build.sandbox`.
    #[must_use]
    pub const fn of_the_ids(self) -> bool {
        matches!(self, Self::Ids | Self::Mapping)
    }

    /// The requirement a failure here is short of, by its id
    /// ([`crate::host`]): `build.subordinate-ids` for the ids' steps,
    /// `build.sandbox` for every other.
    #[must_use]
    pub const fn requirement(self) -> &'static str {
        if self.of_the_ids() {
            "build.subordinate-ids"
        } else {
            "build.sandbox"
        }
    }
}

impl std::fmt::Display for Step {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.word())
    }
}

/// How a part of the sandbox that failed at a step says which, on its own
/// standard error: the channel the build reads it on, which no program
/// writes to -- theirs is the standard output (`Said`).
const RECORD: &str = "atomos-sandbox-step: ";

/// The line a part of the sandbox writes where it failed at `step`, the
/// kernel having answered `errno`.
#[must_use]
pub(super) fn record(step: Step, errno: Option<i32>) -> String {
    match errno {
        Some(errno) => format!("{RECORD}{step}\t{errno}"),
        None => format!("{RECORD}{step}\t-"),
    }
}

/// The step and the kernel's answer a line of the sandbox's own standard
/// error records, where it is such a line ([`record`]).
#[must_use]
pub(super) fn recorded(line: &str) -> Option<(Step, Option<i32>)> {
    let (word, errno) = line.strip_prefix(RECORD)?.split_once('\t')?;
    let step = Step::named(word)?;
    match errno {
        "-" => Some((step, None)),
        number => Some((step, Some(number.parse().ok()?))),
    }
}

/// What the probe found: the first step that failed, if one did, and the
/// work file system's timestamp granularity, where it could be measured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probed {
    /// The first step that failed, with why.
    pub failed: Option<Failed>,
    /// The finest unit the work file system's change times are kept in.
    pub granularity: Option<Duration>,
}

/// A step of the probe that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    /// Which.
    pub step: Step,
    /// What the kernel answered, where it was a system call.
    pub errno: Option<i32>,
    /// What the sandbox said of it, whole.
    pub said: String,
    /// What on this machine is known to answer so, the likeliest first.
    pub causes: Vec<Cause>,
}

impl Failed {
    /// The kernel's answer by its name, `EPERM`, where there was one.
    #[must_use]
    pub fn errno_name(&self) -> Option<String> {
        self.errno.map(errno_name)
    }
}

impl std::fmt::Display for Failed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "step `{}` failed", self.step)?;
        if let Some(name) = self.errno_name() {
            write!(formatter, " ({name})")?;
        }
        write!(formatter, ": {}", self.said)?;
        // What the set-up's own message said already is not said again.
        for cause in &self.causes {
            let cause = cause.to_string();
            if !self.said.contains(&cause) {
                write!(formatter, ". {cause}")?;
            }
        }
        Ok(())
    }
}

/// The names of the kernel's answers a step of the sandbox meets, as
/// errno(3) gives them; another by its number.
fn errno_name(number: i32) -> String {
    let errno = Errno::new(number);
    [
        (Errno::PERM, "EPERM"),
        (Errno::ACCESS, "EACCES"),
        (Errno::INVAL, "EINVAL"),
        (Errno::OPNOTSUPP, "EOPNOTSUPP"),
        (Errno::NOSPC, "ENOSPC"),
        (Errno::NOENT, "ENOENT"),
        (Errno::NODEV, "ENODEV"),
        (Errno::NOSYS, "ENOSYS"),
        (Errno::BUSY, "EBUSY"),
        (Errno::XDEV, "EXDEV"),
    ]
    .into_iter()
    .find_map(|(known, name)| (Some(known) == errno).then(|| name.to_owned()))
    .unwrap_or_else(|| format!("errno {number}"))
}

/// The finest decimal unit, from a nanosecond to a second, that divides
/// every one of `nanoseconds` -- the nanosecond parts of change times a file
/// system wrote one after another: the unit it keeps them in. A file system
/// that keeps whole seconds -- ext4 with 128-byte inodes, an old or a tiny
/// one -- writes 0 every time; one that keeps the kernel's clock writes
/// nanoseconds no unit coarser than a few divides, and the chance that four
/// of them are all whole milliseconds is a trillionth.
///
/// None for no samples.
#[must_use]
pub(super) fn granularity(nanoseconds: &[u32]) -> Option<Duration> {
    if nanoseconds.is_empty() {
        return None;
    }
    let mut unit: u32 = 1_000_000_000;
    while unit > 1 && nanoseconds.iter().any(|sample| sample % unit != 0) {
        unit /= 10;
    }
    Some(Duration::from_nanos(u64::from(unit)))
}

/// How many change times [`granularity_of`] samples.
const SAMPLES: usize = 4;

/// What a measurement names its file for the times after, in the sandbox's
/// directory: this, then the process's id and the measurement's number, so
/// that two runs measuring at once each change a file of their own.
const TIMESTAMPS: &str = "timestamps";

/// How many measurements this process made: each one's own number.
static MEASURED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The granularity of the change times of the file system `work` is on: a
/// file of the probe's own changed [`SAMPLES`] times, its change time read
/// back after each, and taken away.
///
/// # Errors
///
/// Where the file cannot be made, changed or read.
pub(super) fn granularity_of(work: &Path) -> Result<Option<Duration>, std::io::Error> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    // Ordering: Relaxed -- a counter for distinct file names alone; no other
    // memory is ordered by it.
    let number = MEASURED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = work.join(format!("{TIMESTAMPS}-{}-{number}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let file = std::fs::File::create(&path)?;
    let sampled = (0..SAMPLES)
        .map(|index| {
            let mode = if index % 2 == 0 { 0o600 } else { 0o640 };
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the probe's own file, made just above, its mode changed to read the filesystem's times"
            )]
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
            let changed = file.metadata()?.ctime_nsec();
            Ok(u32::try_from(changed).unwrap_or(0))
        })
        .collect::<Result<Vec<u32>, std::io::Error>>();
    let _ = std::fs::remove_file(&path);
    Ok(granularity(&sampled?))
}

/// Whether change times kept in `granularity` are fine enough for the
/// guard of the layer below the programs: it waits two ticks of the
/// coarsest clock Linux keeps them by ([`super::Fingerprint::SETTLE`]), so
/// a unit of at most half of that shows every change after it.
#[must_use]
pub fn fine_enough(granularity: Duration) -> bool {
    granularity.saturating_mul(2) <= super::Fingerprint::SETTLE
}

/// What this machine says of itself that explains a step refused: read
/// once, where a step failed, and judged by `causes`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Machine {
    /// A switch of the kernel's that turns user namespaces off, where one
    /// is 0, by its path.
    pub(super) switch: Option<&'static str>,
    /// Whether `SELinux` enforces.
    pub(super) selinux: bool,
    /// This process's own security label, as `/proc/self/attr` says it.
    pub(super) label: Option<String>,
    /// Whether a container's marker is there: `/.dockerenv`,
    /// `/run/.containerenv`.
    pub(super) container: bool,
    /// Whether Ubuntu's `AppArmor` switch for user namespaces is on
    /// ([`restricts`]).
    pub(super) restricting: bool,
    /// The magic number of the work file system (statfs(2)).
    pub(super) filesystem: Option<u64>,
    /// The kernel's version, major and minor.
    pub(super) kernel: Option<(u32, u32)>,
    /// `OpenZFS`'s version, major and minor, where its module is loaded.
    pub(super) zfs: Option<(u32, u32)>,
    /// Each of the files above that could not be read -- any failure but
    /// the file's absence -- said whole: what is not known is said as such,
    /// never taken for absent (§6).
    pub(super) unread: Vec<String>,
}

/// The magic numbers statfs(2) names the file systems by that a cause
/// names.
mod magic {
    /// tmpfs.
    pub(super) const TMPFS: u64 = 0x0102_1994;
    /// `OpenZFS`.
    pub(super) const ZFS: u64 = 0x2fc1_2fc1;
    /// XFS.
    pub(super) const XFS: u64 = 0x5846_5342;
    /// overlayfs.
    pub(super) const OVERLAY: u64 = 0x794c_7630;
}

/// The switches of the kernel's that turn user namespaces off where they
/// are 0, each with what that means.
pub(super) const SWITCHES: [(&str, &str); 2] = [
    (
        "/proc/sys/kernel/unprivileged_userns_clone",
        "unprivileged user namespaces are turned off",
    ),
    (
        "/proc/sys/user/max_user_namespaces",
        "no user namespaces may be made",
    ),
];

impl Machine {
    /// What this machine says, the work file system's being `work`'s.
    #[must_use]
    pub(super) fn read(work: &Path) -> Self {
        Self::read_under(Path::new("/"), work)
    }

    /// [`Machine::read`], each file of the kernel's read under `root` --
    /// the machine's `/`, or a test's. Only a file that is not there is
    /// absent; one that could not be read is said in [`Machine::unread`].
    fn read_under(root: &Path, work: &Path) -> Self {
        let under = |path: &str| root.join(path.trim_start_matches('/'));
        let mut unread = Vec::new();
        let mut read = |path: &str| {
            super::security_modules::present(&under(path)).unwrap_or_else(|error| {
                unread.push(format!("{path} could not be read: {}", said(&error)));
                None
            })
        };
        // Its first two numbers, as the floor is held to them
        // (`atomos_syscall::seccomp::release_of`): a kernel's release, and
        // OpenZFS's version, which is written alike.
        let version =
            |text: Option<String>| atomos_syscall::seccomp::release_of(text?.trim().as_bytes());
        let switch = SWITCHES.iter().find_map(|(path, _)| {
            read(path)
                .is_some_and(|value| value.trim() == "0")
                .then_some(*path)
        });
        let selinux = read("/sys/fs/selinux/enforce").is_some_and(|value| value.trim() == "1");
        let restricting = restricts(read(super::security_modules::APPARMOR_RESTRICTS).as_deref());
        let kernel = version(read("/proc/sys/kernel/osrelease"));
        let zfs = version(read("/sys/module/zfs/version"));
        let label =
            label(|path| super::security_modules::label(&under(path))).unwrap_or_else(|error| {
                unread.push(format!(
                    "this process's own label could not be read: {}",
                    said(&error)
                ));
                None
            });
        let mut container = false;
        for marker in ["/.dockerenv", "/run/.containerenv"] {
            match under(marker).try_exists() {
                Ok(found) => container |= found,
                Err(error) => unread.push(format!(
                    "whether {marker} exists could not be read: {}",
                    said(&error)
                )),
            }
        }
        let filesystem = match atomos_syscall::fs::statfs(work) {
            Ok(found) => u64::try_from(found.f_type).ok(),
            // The work directory not made yet: no file system to name.
            Err(Errno::NOENT) => None,
            Err(error) => {
                unread.push(format!(
                    "the file system of {} could not be read: {}",
                    work.display(),
                    said(&error)
                ));
                None
            }
        };
        Self {
            switch,
            selinux,
            label,
            container,
            restricting,
            filesystem,
            kernel,
            zfs,
            unread,
        }
    }
}

/// This process's own security label, as `read` gives the files of
/// `/proc/self/attr`: `AppArmor`'s own where the kernel has one, else the
/// one every security module shares.
///
/// # Errors
///
/// What reading either failed with, as `read` says it.
fn label(
    mut read: impl FnMut(&str) -> Result<Option<String>, std::io::Error>,
) -> Result<Option<String>, std::io::Error> {
    match read("/proc/self/attr/apparmor/current")? {
        Some(label) => Ok(Some(label)),
        None => read("/proc/self/attr/current"),
    }
}

/// Whether Ubuntu's `AppArmor` switch for user namespaces, read as
/// `value`, restricts them: where it reads 1. A switch at 0, or none,
/// restricts nothing.
fn restricts(value: Option<&str>) -> bool {
    value.is_some_and(|value| value.trim() == "1")
}

/// A cause known to refuse a step of the sandbox, with what to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    /// A switch of the kernel's turns user namespaces off.
    Switch {
        /// Its path.
        path: &'static str,
    },
    /// A container's seccomp profile, which may refuse user namespaces and
    /// mounts.
    Container,
    /// `SELinux` enforces, and its policy may refuse the domain.
    SeLinux,
    /// Ubuntu's `AppArmor` restriction of user namespaces.
    NamespacesRestricted,
    /// A profile of somebody else's confines this process.
    ConfiningProfile {
        /// Its name.
        profile: String,
    },
    /// No security module's label explains a refused `unshare` or mount:
    /// a seccomp filter does (a systemd unit's `SystemCallFilter=`, a
    /// container's profile).
    Seccomp,
    /// tmpfs keeps no `user.` attributes before Linux 6.6.
    TmpfsAttributes {
        /// The kernel's version.
        kernel: (u32, u32),
    },
    /// `OpenZFS` before 2.2 is no overlay's upper layer.
    ZfsOverlay {
        /// Its version.
        zfs: (u32, u32),
    },
    /// XFS made with `ftype=0` keeps no file types in its directories,
    /// which an overlay's upper layer needs.
    XfsFileTypes,
    /// The work directory is on an overlay itself -- a container's root.
    OverlayOnOverlay,
    /// A file of the machine's that says what refuses a step could not be
    /// read (`Machine::unread`): what it would have said is not known.
    Unread {
        /// Which, and why, said whole.
        what: String,
    },
}

impl Cause {
    /// Its id, as `--json` says it.
    #[must_use]
    pub const fn id(&self) -> &'static str {
        match self {
            Self::Switch { .. } => "kernel-switch",
            Self::Container => "container",
            Self::SeLinux => "selinux",
            Self::NamespacesRestricted => "apparmor-restriction",
            Self::ConfiningProfile { .. } => "apparmor-profile",
            Self::Seccomp => "seccomp",
            Self::TmpfsAttributes { .. } => "tmpfs-before-6.6",
            Self::ZfsOverlay { .. } => "zfs-before-2.2",
            Self::XfsFileTypes => "xfs-ftype-0",
            Self::OverlayOnOverlay => "overlay-on-overlay",
            Self::Unread { .. } => "unread",
        }
    }
}

impl std::fmt::Display for Cause {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Switch { path } => {
                let means = SWITCHES
                    .iter()
                    .find_map(|(switch, means)| (switch == path).then_some(*means))
                    .unwrap_or("user namespaces are turned off");
                write!(
                    formatter,
                    "{path} is 0: {means}, and the sandbox is one. It is a setting of the build \
                     machine's kernel (sysctl)"
                )
            }
            Self::Container => formatter.write_str(
                "this runs in a container, whose seccomp profile may refuse user namespaces and \
                 mounts (Docker's default one does, Podman's does not), and whose masks of /proc \
                 refuse a fresh one",
            ),
            Self::SeLinux => formatter.write_str(
                "SELinux enforces here, and a policy that refuses this program's domain a user \
                 namespace or a mount in it says so in the audit log (`ausearch -m avc -ts \
                 recent`)",
            ),
            Self::NamespacesRestricted => write!(
                formatter,
                "{} is 1 and atomos runs as \"unconfined\", or in the profile Ubuntu moves such \
                 a program into, \"unprivileged_userns\": AppArmor lets an unconfined program \
                 make a user namespace but takes every capability in it away, and the sandbox is \
                 one. The supported way is the \
                 AppArmor profile atomos ships, which allows it the user namespace for its \
                 sandbox alone: install it as /etc/apparmor.d/atomos, with atomos at {}, where \
                 root alone writes it, and load it with `apparmor_parser -r \
                 /etc/apparmor.d/atomos` as root (the atomos Manual, \"Requirements\", \
                 \"Ubuntu's restriction of user namespaces\")",
                super::security_modules::APPARMOR_RESTRICTS,
                super::security_modules::INSTALLED
            ),
            Self::ConfiningProfile { profile } => write!(
                formatter,
                "this process runs under the AppArmor profile {profile}, which has to allow it \
                 `userns`"
            ),
            Self::Seccomp => formatter.write_str(
                "no security module's label explains it, so a seccomp filter does: a systemd \
                 unit's `SystemCallFilter=` without `@mount`, or a container's profile. Build \
                 from a process without one",
            ),
            Self::TmpfsAttributes {
                kernel: (major, minor),
            } => write!(
                formatter,
                "tmpfs keeps `user.` attributes from Linux 6.6 on, and this kernel is \
                 {major}.{minor}: the build machine needs Linux 6.6 or newer (Q-308)"
            ),
            Self::ZfsOverlay {
                zfs: (major, minor),
            } => write!(
                formatter,
                "OpenZFS is an overlay's upper layer from 2.2 on, and this one is \
                 {major}.{minor}: keep the cache on another file system, or update OpenZFS"
            ),
            Self::XfsFileTypes => formatter.write_str(
                "an XFS made with `ftype=0` keeps no file types in its directories, which an \
                 overlay's upper layer needs (`xfs_info <mount point>` says `ftype=`): keep the \
                 cache on another file system",
            ),
            Self::OverlayOnOverlay => formatter.write_str(
                "the cache is on an overlay itself -- a container's root -- and an overlay's \
                 upper layer cannot be one: keep the cache on a volume of its own",
            ),
            Self::Unread { what } => write!(
                formatter,
                "{what}, so what it says of this machine is not known: atomos reads it as the \
                 kernel mounts it, which has to be readable to the user running atomos"
            ),
        }
    }
}

/// What on `machine` is known to refuse `step` with `errno`, the likeliest
/// first, and after them each file of the machine's that could not be read
/// ([`Cause::Unread`]): none where nothing known explains it and every file
/// was read.
#[must_use]
pub(super) fn causes(step: Step, errno: Option<i32>, machine: &Machine) -> Vec<Cause> {
    let mut found = known_causes(step, errno, machine);
    found.extend(unread(machine));
    found
}

/// Each file of `machine`'s that could not be read, as a cause.
fn unread(machine: &Machine) -> impl Iterator<Item = Cause> + '_ {
    machine
        .unread
        .iter()
        .map(|what| Cause::Unread { what: what.clone() })
}

/// [`causes`], of what `machine` was read to say.
fn known_causes(step: Step, errno: Option<i32>, machine: &Machine) -> Vec<Cause> {
    // A user namespace beyond the limit `max_user_namespaces` sets is
    // refused with `ENOSPC` (user_namespaces(7)); every other refusal of a
    // namespace or a mount, a security module's included, with `EPERM` or
    // `EACCES`.
    let errno_is = |wanted: Errno| errno.is_some_and(|errno| Errno::new(errno) == Some(wanted));
    if step == Step::Namespaces && errno_is(Errno::NOSPC) {
        return machine
            .switch
            .filter(|path| *path == SWITCHES[1].0)
            .map(|path| Cause::Switch { path })
            .into_iter()
            .collect();
    }
    let refused = errno_is(Errno::PERM) || errno_is(Errno::ACCESS);
    match step {
        Step::Namespaces
        | Step::Mounts
        | Step::System
        | Step::Devices
        | Step::Isolated
        | Step::Proc
        | Step::Root
            if refused =>
        {
            refusing(step, machine)
        }
        // The ids' steps, refused where the restriction took the
        // namespace's capabilities: leaving the build's groups and writing
        // the mapping are what the sandbox does first with them.
        Step::Ids | Step::Mapping if refused => restricted(machine).into_iter().collect(),
        Step::Attributes | Step::Overlay => layered(step, errno, machine),
        Step::MemoryAttributes => machine
            .kernel
            .filter(|kernel| *kernel < atomos_syscall::seccomp::FLOOR)
            .map(|kernel| Cause::TmpfsAttributes { kernel })
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

/// The profile this process runs under, as `AppArmor` says its label:
/// `None` where none is read.
fn profile(machine: &Machine) -> Option<&str> {
    let label = machine
        .label
        .as_deref()
        .map(|label| label.trim_end_matches(['\n', '\0']).trim());
    label.map(|label| label.split(" (").next().unwrap_or(label))
}

/// Ubuntu's restriction, where it is on and this process runs unconfined
/// or in the profile Ubuntu moves such a process into.
fn restricted(machine: &Machine) -> Option<Cause> {
    (machine.restricting
        && matches!(
            profile(machine),
            Some("unconfined" | "unprivileged_userns") | None
        ))
    .then_some(Cause::NamespacesRestricted)
}

/// What may refuse the sandbox's namespaces, or a mount in them.
fn refusing(step: Step, machine: &Machine) -> Vec<Cause> {
    let mut said = Vec::new();
    // `max_user_namespaces` refuses with `ENOSPC` (`causes`), the other
    // switch with `EPERM`.
    let switched = machine
        .switch
        .filter(|path| step == Step::Namespaces && *path == SWITCHES[0].0);
    if let Some(path) = switched {
        said.push(Cause::Switch { path });
    }
    if machine.container {
        said.push(Cause::Container);
    }
    if machine.selinux {
        said.push(Cause::SeLinux);
    }
    let profile = profile(machine);
    let confined = match profile {
        // SELinux's own labels are contexts, user:role:type:level.
        Some(profile) if profile.contains(':') => false,
        Some("unconfined" | "unprivileged_userns") | None if machine.restricting => {
            said.push(Cause::NamespacesRestricted);
            true
        }
        Some("unconfined" | "unprivileged_userns") | None => false,
        Some(profile) => {
            said.push(Cause::ConfiningProfile {
                profile: profile.to_owned(),
            });
            true
        }
    };
    if !confined
        && !machine.selinux
        && switched.is_none()
        && matches!(step, Step::Namespaces | Step::Mounts | Step::Isolated)
    {
        said.push(Cause::Seccomp);
    }
    said
}

/// What may keep the work file system from carrying the upper layer.
fn layered(step: Step, errno: Option<i32>, machine: &Machine) -> Vec<Cause> {
    let errno = errno.and_then(Errno::new);
    match machine.filesystem {
        Some(magic::TMPFS) => machine
            .kernel
            .filter(|kernel| *kernel < atomos_syscall::seccomp::FLOOR)
            .map(|kernel| Cause::TmpfsAttributes { kernel })
            .into_iter()
            .collect(),
        Some(magic::ZFS) => machine
            .zfs
            .filter(|zfs| *zfs < (2, 2))
            .map(|zfs| Cause::ZfsOverlay { zfs })
            .into_iter()
            .collect(),
        Some(magic::XFS) if step == Step::Overlay && errno == Some(Errno::INVAL) => {
            vec![Cause::XfsFileTypes]
        }
        Some(magic::OVERLAY) => vec![Cause::OverlayOnOverlay],
        _ => Vec::new(),
    }
}

/// What may be refusing a user namespace on `machine`, said where making
/// one failed: what the kernel and its security modules make of it there,
/// after the usual reason -- and each file that says it that could not be
/// read, said as such.
#[must_use]
pub(super) fn refusing_namespaces_on(machine: &Machine) -> String {
    let mut said =
        String::from("a kernel with unprivileged user namespaces turned off is the usual reason");
    for cause in refusing(Step::Namespaces, machine)
        .into_iter()
        .chain(unread(machine))
    {
        if !matches!(cause, Cause::Switch { .. } | Cause::Seccomp) {
            said.push_str("; ");
            said.push_str(&cause.to_string());
        }
    }
    said
}

/// What the mapping of the ids came to (`mapped`), and whether the inside
/// could be spoken to at all (`told`), as the parts' records -- `heard`,
/// the helper having ended with `status` -- place what failed.
///
/// # Errors
///
/// The step the mapping stopped at, or [`Step::Told`], with what the parts
/// said.
pub(super) fn mapped_and_told(
    mapped: Result<Mapping, Error>,
    told: bool,
    heard: &Heard,
    status: std::process::ExitStatus,
) -> Result<(), Error> {
    match mapped {
        Ok(Mapping::Mapped) => {}
        Ok(Mapping::Ended) => {
            return Err(heard.located(
                Step::Namespaces,
                format!(
                    "the sandbox stopped before it had a namespace of its own ({status}): {}{}{}",
                    refusing_namespaces(),
                    heard.own(),
                    heard.programs()
                ),
            ));
        }
        Err(Error::Unavailable { why }) => {
            return Err(Error::Unavailable {
                why: format!("{why}{}{}", heard.own(), heard.programs()),
            });
        }
        Err(Error::SetUp { step, errno, why }) => {
            return Err(Error::SetUp {
                step,
                errno,
                why: format!("{why}{}{}", heard.own(), heard.programs()),
            });
        }
        Err(other) => return Err(other),
    }
    if told {
        Ok(())
    } else {
        Err(Error::SetUp {
            step: Step::Told,
            errno: None,
            why: format!("the sandbox could not be spoken to{}", heard.own()),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_syscall_process::Errno;

    use super::{
        Cause, Error, Failed, Heard, Machine, Mapping, Step, causes, fine_enough, granularity,
        granularity_of, label, magic, mapped_and_told, record, recorded, refusing_namespaces_on,
        restricts,
    };

    const EPERM: Option<i32> = Some(Errno::PERM.raw_os_error());
    const EACCES: Option<i32> = Some(Errno::ACCESS.raw_os_error());
    const EINVAL: Option<i32> = Some(Errno::INVAL.raw_os_error());
    const EOPNOTSUPP: Option<i32> = Some(Errno::OPNOTSUPP.raw_os_error());

    /// Requirement: a part of the sandbox that failed names its step and
    /// the kernel's answer to the build, which reads it back (M15.54, B2).
    /// Technique: property -- every step, with and without an answer,
    /// round trips; and partition of lines that are no record. Oracle: the
    /// record's definition.
    #[test]
    fn every_step_and_answer_comes_back_as_it_was_recorded_and_nothing_else_is_a_record() {
        for step in Step::ALL {
            assert_eq!(Step::named(step.word()), Some(step));
            for errno in [None, Some(1), Some(95), Some(i32::MAX)] {
                assert_eq!(recorded(&record(step, errno)), Some((step, errno)));
            }
        }
        for line in [
            "",
            "atomos: a notice",
            "atomos-sandbox-step: overlay",
            "atomos-sandbox-step: nowhere\t1",
            "atomos-sandbox-step: overlay\tone",
            " atomos-sandbox-step: overlay\t1",
        ] {
            assert_eq!(recorded(line), None, "{line:?}");
        }
        // Only the ids' own steps leave a build to the cache.
        let of_the_ids: Vec<Step> = Step::ALL
            .into_iter()
            .filter(|step| step.of_the_ids())
            .collect();
        assert_eq!(of_the_ids, [Step::Ids, Step::Mapping]);
        for step in Step::ALL {
            let row = if step.of_the_ids() {
                "build.subordinate-ids"
            } else {
                "build.sandbox"
            };
            assert_eq!(step.requirement(), row, "{step}");
        }
    }

    /// Requirement: the probe measures the work file system's timestamp
    /// granularity (build-host #14). Technique: boundary over the decimal
    /// units, and the empty sample. Oracle: arithmetic -- the largest power
    /// of ten up to a second dividing every sample.
    #[test]
    fn the_granularity_is_the_finest_unit_dividing_every_change_time() {
        assert_eq!(granularity(&[]), None);
        assert_eq!(granularity(&[0, 0, 0, 0]), Some(Duration::from_secs(1)));
        assert_eq!(
            granularity(&[10_000_000, 990_000_000, 0, 20_000_000]),
            Some(Duration::from_millis(10))
        );
        assert_eq!(
            granularity(&[123_456_789, 4, 0, 0]),
            Some(Duration::from_nanos(1))
        );
        assert_eq!(
            granularity(&[500_000_000]),
            Some(Duration::from_millis(100))
        );
        // Fine enough: at most half the guard's settling time.
        assert!(fine_enough(Duration::from_millis(10)));
        assert!(!fine_enough(Duration::from_millis(100)));
        assert!(!fine_enough(Duration::from_secs(1)));
        assert!(fine_enough(Duration::from_nanos(1)));
    }

    /// Requirement: as above, measured on a real file system. Technique:
    /// a run on the test's own directory. Oracle: every file system a test
    /// runs on (ext4 with large inodes, XFS, Btrfs, tmpfs) keeps change
    /// times finer than the guard needs, and the probe's file is gone after.
    #[test]
    fn a_file_system_of_the_kernel_s_clock_is_measured_fine_enough() {
        let directory = tempfile::tempdir().expect("a directory");
        let measured = granularity_of(directory.path())
            .expect("measured")
            .expect("samples");
        assert!(fine_enough(measured), "{measured:?}");
        assert_eq!(
            std::fs::read_dir(directory.path()).expect("read").count(),
            0
        );
        let gone = granularity_of(&directory.path().join("absent")).expect_err("no directory");
        assert_eq!(gone.kind(), std::io::ErrorKind::NotFound);
    }

    fn machine() -> Machine {
        Machine {
            label: Some("unconfined\n".to_owned()),
            kernel: Some((6, 12)),
            ..Machine::default()
        }
    }

    /// Requirement: Ubuntu's `AppArmor` switch for user namespaces is a
    /// cause where it is on, and only there (M15.54, B2). Technique:
    /// partition over what the switch reads -- 1, 0, absent, padded.
    /// Oracle: the kernel's `apparmor_restrict_unprivileged_userns` (1
    /// restricts, 0 does not): with it at 0, an unconfined program's
    /// namespace refused is a filter's doing, not the restriction's.
    #[test]
    fn the_apparmor_switch_restricts_only_where_it_reads_one() {
        assert!(restricts(Some("1\n")));
        assert!(restricts(Some("1")));
        for off in [Some("0\n"), Some("0"), Some(""), Some("2\n"), None] {
            assert!(!restricts(off), "{off:?}");
        }
        let off = Machine {
            restricting: restricts(Some("0\n")),
            ..machine()
        };
        assert_eq!(causes(Step::Namespaces, EPERM, &off), [Cause::Seccomp]);
        let on = Machine {
            restricting: restricts(Some("1\n")),
            ..machine()
        };
        assert_eq!(
            causes(Step::Namespaces, EPERM, &on),
            [Cause::NamespacesRestricted]
        );
        // The ids' steps, refused once the namespace is made without its
        // capabilities: the restriction where it is on, nothing where not.
        for step in [Step::Ids, Step::Mapping] {
            assert_eq!(causes(step, EPERM, &on), [Cause::NamespacesRestricted]);
            assert_eq!(causes(step, EPERM, &machine()), []);
        }
        // Restricted alike where no label is read, and under Ubuntu's own
        // profile for programs that make namespaces.
        for label in [None, Some("unprivileged_userns (enforce)\n".to_owned())] {
            let unlabelled = Machine {
                label,
                ..on.clone()
            };
            assert_eq!(
                causes(Step::Namespaces, EPERM, &unlabelled),
                [Cause::NamespacesRestricted]
            );
        }
    }

    /// Requirement: the process's security label is `AppArmor`'s own where
    /// the kernel has one, else the shared one (M15.54, B2). Technique:
    /// partition over which of the two files is there. Oracle: proc(5)'s
    /// `/proc/pid/attr/apparmor/current` and `/proc/pid/attr/current`.
    #[test]
    fn the_label_is_apparmor_s_own_else_the_shared_one() {
        let files = |own: Option<&str>, shared: Option<&str>| {
            let (own, shared) = (own.map(str::to_owned), shared.map(str::to_owned));
            move |path: &str| match path {
                "/proc/self/attr/apparmor/current" => Ok(own.clone()),
                "/proc/self/attr/current" => Ok(shared.clone()),
                other => panic!("{other} is not read"),
            }
        };
        assert_eq!(
            label(files(Some("unconfined\n"), Some("other\n")))
                .expect("read")
                .as_deref(),
            Some("unconfined\n")
        );
        assert_eq!(
            label(files(None, Some("system_u:system_r:unconfined_t\n")))
                .expect("read")
                .as_deref(),
            Some("system_u:system_r:unconfined_t\n")
        );
        assert_eq!(label(files(None, None)).expect("read"), None);
        // A label that could not be read is the error, never the other's.
        let refused = label(|path: &str| match path {
            "/proc/self/attr/apparmor/current" => Err(std::io::Error::from_raw_os_error(
                Errno::ACCESS.raw_os_error(),
            )),
            other => panic!("{other} is not read"),
        })
        .expect_err("refused");
        assert_eq!(refused.raw_os_error(), Some(Errno::ACCESS.raw_os_error()));
    }

    /// Verifies: REQ-SEC-11. Technique: partition, fault-injection. Oracle:
    /// specification -- only a file that is not there is absent (§6).
    /// The machine read under a root of the test's own: a label only the
    /// older `attr/current` holds is read there, and every file that could
    /// not be read -- the `SELinux` switch a directory, a container's marker
    /// and `AppArmor`'s switch under a file -- is said with why, as a cause
    /// and where a namespace is refused, never taken for absent.
    #[test]
    fn a_file_of_the_machine_s_that_could_not_be_read_is_said_never_taken_for_absent() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-machine-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        let work = root.join("work");
        std::fs::create_dir_all(&work).expect("the work directory");
        // Read whole -- nothing there -- nothing is said unread.
        let whole = Machine::read_under(root, &work);
        assert_eq!(whole.unread, Vec::<String>::new());
        assert_eq!((whole.label.as_deref(), whole.selinux), (None, false));
        std::fs::create_dir_all(root.join("sys/fs/selinux/enforce")).expect("a directory");
        std::fs::create_dir_all(root.join("proc/self/attr")).expect("attr");
        std::fs::write(
            root.join("proc/self/attr/current"),
            "snap.thing (enforce)\n",
        )
        .expect("a label");
        std::fs::write(root.join("run"), "").expect("a file where /run is");
        std::fs::create_dir_all(root.join("proc/sys/kernel")).expect("the kernel's switches");
        std::fs::create_dir_all(
            root.join(super::super::security_modules::APPARMOR_RESTRICTS.trim_start_matches('/')),
        )
        .expect("a directory where AppArmor's switch is");
        let machine = Machine::read_under(root, &work);
        assert_eq!(machine.label.as_deref(), Some("snap.thing (enforce)\n"));
        for unread in [
            "/sys/fs/selinux/enforce could not be read: ",
            "whether /run/.containerenv exists could not be read: ",
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns could not be read: ",
        ] {
            assert!(
                machine.unread.iter().any(|said| said.starts_with(unread)),
                "{unread}: {:?}",
                machine.unread
            );
        }
        assert_eq!(machine.unread.len(), 3, "{:?}", machine.unread);
        let said = refusing_namespaces_on(&machine);
        assert!(
            said.contains("this process runs under the AppArmor profile snap.thing"),
            "{said}"
        );
        for what in &machine.unread {
            assert!(said.contains(&format!("; {what}")), "{what}: {said}");
        }
        let found = causes(Step::Namespaces, EPERM, &machine);
        assert_eq!(
            found.iter().filter(|cause| cause.id() == "unread").count(),
            3,
            "{found:?}"
        );
        assert!(
            matches!(found.last(), Some(Cause::Unread { what }) if what == &machine.unread[2]),
            "{found:?}"
        );
        // A label that could not be read is said, never taken for none.
        std::fs::remove_file(root.join("proc/self/attr/current")).expect("removed");
        std::fs::create_dir(root.join("proc/self/attr/current")).expect("a directory");
        let unlabelled = Machine::read_under(root, &work);
        assert_eq!(unlabelled.label, None);
        assert!(
            unlabelled
                .unread
                .iter()
                .any(|said| said.starts_with("this process's own label could not be read: ")),
            "{:?}",
            unlabelled.unread
        );
        // A work directory whose file system cannot be read -- a file where
        // a directory of its path is -- is said, never taken for one not
        // made yet.
        let beneath_a_file = root.join("run/work");
        let unstated = Machine::read_under(root, &beneath_a_file);
        assert_eq!(unstated.filesystem, None);
        let unread = format!(
            "the file system of {} could not be read: ",
            beneath_a_file.display()
        );
        assert!(
            unstated.unread.iter().any(|said| said.starts_with(&unread)),
            "{:?}",
            unstated.unread
        );
    }

    /// Requirement: a refused namespace or mount is explained by what on
    /// the machine refuses it -- a kernel switch, a container, `SELinux`,
    /// `AppArmor`, else seccomp (M15.54, B2). Technique: partition over the
    /// causes and their combinations, each step and answer. Oracle: the
    /// research's cause table (build-host-assumptions §3, #5, #6, #18) and
    /// the kernel's documented answers: unshare(2) and mount(2) refuse with
    /// `EPERM`, an LSM may with `EACCES`.
    #[test]
    fn a_refused_namespace_or_mount_is_explained_by_what_refuses_it_here() {
        // Nothing known refuses it, and a namespace refused: a filter.
        assert_eq!(
            causes(Step::Namespaces, EPERM, &machine()),
            [Cause::Seccomp]
        );
        assert_eq!(causes(Step::Mounts, EACCES, &machine()), [Cause::Seccomp]);
        // A /proc refused in a container: its masks, and no filter.
        let contained = Machine {
            container: true,
            ..machine()
        };
        assert_eq!(causes(Step::Proc, EPERM, &contained), [Cause::Container]);
        assert_eq!(
            causes(Step::Namespaces, EPERM, &contained),
            [Cause::Container, Cause::Seccomp]
        );
        // The switch, SELinux and AppArmor, together, in that order.
        let everything = Machine {
            switch: Some("/proc/sys/kernel/unprivileged_userns_clone"),
            selinux: true,
            restricting: true,
            ..contained.clone()
        };
        let named = causes(Step::Namespaces, EPERM, &everything);
        assert_eq!(
            named,
            [
                Cause::Switch {
                    path: "/proc/sys/kernel/unprivileged_userns_clone"
                },
                Cause::Container,
                Cause::SeLinux,
                Cause::NamespacesRestricted
            ]
        );
        assert!(
            named[0]
                .to_string()
                .contains("unprivileged user namespaces are turned off"),
            "{}",
            named[0]
        );
        // The limit of user namespaces refuses with ENOSPC, and nothing
        // else does: user_namespaces(7).
        let limited = Machine {
            switch: Some("/proc/sys/user/max_user_namespaces"),
            ..contained.clone()
        };
        let enospc = Some(Errno::NOSPC.raw_os_error());
        let named = causes(Step::Namespaces, enospc, &limited);
        assert_eq!(
            named,
            [Cause::Switch {
                path: "/proc/sys/user/max_user_namespaces"
            }]
        );
        assert!(
            named[0]
                .to_string()
                .contains("no user namespaces may be made"),
            "{}",
            named[0]
        );
        assert_eq!(
            causes(Step::Namespaces, EPERM, &limited),
            [Cause::Container, Cause::Seccomp]
        );
        assert_eq!(causes(Step::Namespaces, enospc, &contained), []);
        assert_eq!(causes(Step::Mounts, enospc, &limited), []);
        // A switch is no cause of a mount refused once the namespace was made.
        assert_eq!(
            causes(Step::Mounts, EPERM, &everything),
            [
                Cause::Container,
                Cause::SeLinux,
                Cause::NamespacesRestricted
            ]
        );
        // A profile of somebody else's, by its name; SELinux's context is
        // none of AppArmor's.
        let profiled = Machine {
            label: Some("snap.code (enforce)\n".to_owned()),
            ..machine()
        };
        assert_eq!(
            causes(Step::Namespaces, EPERM, &profiled),
            [Cause::ConfiningProfile {
                profile: "snap.code".to_owned()
            }]
        );
        let labelled = Machine {
            label: Some("unconfined_u:unconfined_r:unconfined_t:s0\0".to_owned()),
            selinux: true,
            ..machine()
        };
        assert_eq!(causes(Step::Namespaces, EPERM, &labelled), [Cause::SeLinux]);
        // An answer that is no refusal is not explained by what refuses.
        assert_eq!(causes(Step::Namespaces, EINVAL, &everything), []);
        assert_eq!(causes(Step::Root, None, &everything), []);
        // Steps no machine's setting explains.
        for step in [Step::Started, Step::Tree, Step::Name] {
            assert_eq!(causes(step, EPERM, &everything), [], "{step}");
        }
    }

    /// Requirement: a work file system that cannot carry the upper layer
    /// is explained by its kind (M15.54, B2; build-host #11). Technique:
    /// partition over the file systems and versions at their bounds.
    /// Oracle: overlayfs's documentation (upper layer: `user.` attributes
    /// with `userxattr`, `d_type`), tmpfs's `user.` attributes from Linux
    /// 6.6 (commit 2daf18a7884d), OpenZFS 2.2's overlay support.
    #[test]
    fn a_layer_refused_is_explained_by_the_file_system_it_is_on() {
        let on = |filesystem, kernel, zfs| Machine {
            filesystem: Some(filesystem),
            kernel: Some(kernel),
            zfs,
            ..machine()
        };
        assert_eq!(
            causes(Step::Overlay, EOPNOTSUPP, &on(magic::TMPFS, (6, 5), None)),
            [Cause::TmpfsAttributes { kernel: (6, 5) }]
        );
        assert_eq!(
            causes(
                Step::Attributes,
                EOPNOTSUPP,
                &on(magic::TMPFS, (6, 6), None)
            ),
            []
        );
        assert_eq!(
            causes(
                Step::Overlay,
                EINVAL,
                &on(magic::ZFS, (6, 12), Some((2, 1)))
            ),
            [Cause::ZfsOverlay { zfs: (2, 1) }]
        );
        assert_eq!(
            causes(
                Step::Overlay,
                EINVAL,
                &on(magic::ZFS, (6, 12), Some((2, 2)))
            ),
            []
        );
        assert_eq!(
            causes(Step::Overlay, EINVAL, &on(magic::XFS, (6, 12), None)),
            [Cause::XfsFileTypes]
        );
        assert_eq!(
            causes(Step::Attributes, EOPNOTSUPP, &on(magic::XFS, (6, 12), None)),
            []
        );
        assert_eq!(
            causes(Step::Overlay, EINVAL, &on(magic::OVERLAY, (6, 12), None)),
            [Cause::OverlayOnOverlay]
        );
        assert_eq!(
            causes(Step::Overlay, EINVAL, &on(0xef53, (6, 12), None)),
            []
        );
        // Q-308's floor as the capability it is: the sandbox's own tmpfs.
        assert_eq!(
            causes(
                Step::MemoryAttributes,
                EOPNOTSUPP,
                &on(0xef53, (6, 1), None)
            ),
            [Cause::TmpfsAttributes { kernel: (6, 1) }]
        );
        assert_eq!(
            causes(
                Step::MemoryAttributes,
                EOPNOTSUPP,
                &on(0xef53, (6, 6), None)
            ),
            []
        );
        // Every cause has an id of its own and says what to do.
        let every = [
            Cause::Switch {
                path: "/proc/sys/kernel/unprivileged_userns_clone",
            },
            Cause::Container,
            Cause::SeLinux,
            Cause::NamespacesRestricted,
            Cause::ConfiningProfile {
                profile: "p".to_owned(),
            },
            Cause::Seccomp,
            Cause::TmpfsAttributes { kernel: (6, 1) },
            Cause::ZfsOverlay { zfs: (2, 1) },
            Cause::XfsFileTypes,
            Cause::OverlayOnOverlay,
        ];
        let ids: std::collections::BTreeSet<&str> = every.iter().map(Cause::id).collect();
        assert_eq!(ids.len(), every.len());
        for cause in &every {
            assert!(!cause.to_string().is_empty(), "{}", cause.id());
        }
        // Ubuntu's restriction names the profile atomos ships and every place
        // it attaches to atomos, which root alone writes.
        let restricted = Cause::NamespacesRestricted.to_string();
        assert!(restricted.contains("apparmor_parser -r"), "{restricted}");
        assert!(
            restricted.contains(
                "apparmor_restrict_unprivileged_userns is 1 and atomos runs as \"unconfined\""
            ),
            "{restricted}"
        );
        assert!(
            restricted.contains(super::super::security_modules::INSTALLED),
            "{restricted}"
        );
    }

    /// Requirement: a step that failed is said with its name, the kernel's
    /// answer by its name -- or its number, where it has none here -- and
    /// each cause the set-up's own message did not already say (M15.54,
    /// B2). Technique: partition -- an answer named, unnamed, none; a cause
    /// said, one not. Oracle: errno(3), the cause's own text.
    #[test]
    fn a_failed_step_is_said_with_its_answer_and_each_cause_once() {
        let cause = Cause::Container;
        let mut failed = Failed {
            step: Step::Namespaces,
            errno: EPERM,
            said: format!("unshare refused: {cause}"),
            causes: vec![cause, Cause::Seccomp],
        };
        let said = failed.to_string();
        assert!(
            said.starts_with("step `namespaces` failed (EPERM): unshare refused: this runs in"),
            "{said}"
        );
        assert_eq!(
            said.matches("this runs in a container").count(),
            1,
            "{said}"
        );
        assert!(said.ends_with(&format!(". {}", Cause::Seccomp)), "{said}");
        failed.errno = Some(4095);
        assert_eq!(failed.errno_name().as_deref(), Some("errno 4095"));
        assert!(
            failed
                .to_string()
                .starts_with("step `namespaces` failed (errno 4095): ")
        );
        failed.errno = None;
        failed.causes.clear();
        assert_eq!(
            failed.to_string(),
            format!(
                "step `namespaces` failed: unshare refused: {}",
                Cause::Container
            )
        );
    }

    /// Requirement: where a user namespace is refused, the message names the
    /// usual reason and what this machine adds (the sandbox's existing
    /// texts). Technique: partition. Oracle: the cause table above.
    #[test]
    fn a_refused_namespace_is_said_with_the_usual_reason_first() {
        let said = refusing_namespaces_on(&machine());
        assert_eq!(
            said,
            "a kernel with unprivileged user namespaces turned off is the usual reason"
        );
        let said = refusing_namespaces_on(&Machine {
            container: true,
            selinux: true,
            ..machine()
        });
        assert!(said.contains("; this runs in a container"), "{said}");
        assert!(said.contains("; SELinux enforces here"), "{said}");
    }

    /// Requirement: the machine is read as it is (M15.54). Technique: a run
    /// here. Oracle: this kernel's own version, and the test's directory's
    /// file system as statfs(2) says it.
    #[test]
    fn this_machine_is_read_with_its_kernel_and_the_work_file_system() {
        let directory = tempfile::tempdir().expect("a directory");
        let read = Machine::read(directory.path());
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").expect("release");
        let mut parts = release.trim().split(['.', '-']);
        let major: u32 = parts.next().expect("major").parse().expect("number");
        assert_eq!(read.kernel.map(|(found, _)| found), Some(major));
        assert!(read.filesystem.is_some());
        let none = Machine::read(&directory.path().join("absent"));
        assert_eq!(none.filesystem, None);
    }

    /// Requirement: what the helper said when the ids' mapping ended, or
    /// the inside could not be spoken to, goes with the error the build
    /// says (M15.54, B2): its own words and the programs' last lines.
    /// Technique: partition of the mapping's outcomes -- mapped and spoken
    /// to, mapped and not spoken to, unavailable, another error -- the
    /// ended and the set-up's own held by the sandbox's runs. Oracle: the
    /// function's contract.
    #[test]
    fn what_the_helper_said_goes_with_the_mapping_s_end() {
        use std::os::unix::process::ExitStatusExt as _;
        let heard = Heard {
            programs: std::collections::VecDeque::from(["a program's last line".to_owned()]),
            own: vec!["the helper's own word".to_owned()],
            failed: None,
        };
        let status = std::process::ExitStatus::from_raw(0);
        assert!(mapped_and_told(Ok(Mapping::Mapped), true, &heard, status).is_ok());
        let Err(Error::SetUp { step, errno, why }) =
            mapped_and_told(Ok(Mapping::Mapped), false, &heard, status)
        else {
            panic!("a sandbox not spoken to is a step that failed");
        };
        assert_eq!((step, errno), (Step::Told, None));
        assert!(
            why.starts_with("the sandbox could not be spoken to"),
            "{why}"
        );
        assert!(why.contains("the helper's own word"), "{why}");
        let unavailable = Error::Unavailable {
            why: "no user namespace".to_owned(),
        };
        let Err(Error::Unavailable { why }) =
            mapped_and_told(Err(unavailable), true, &heard, status)
        else {
            panic!("an unavailable sandbox stays one");
        };
        assert!(why.starts_with("no user namespace"), "{why}");
        assert!(why.contains("the helper's own word"), "{why}");
        assert!(why.contains("a program's last line"), "{why}");
        let other = Error::FirstProcess {
            status: "with 1".to_owned(),
        };
        assert!(matches!(
            mapped_and_told(Err(other), true, &heard, status),
            Err(Error::FirstProcess { status }) if status == "with 1"
        ));
    }
}
