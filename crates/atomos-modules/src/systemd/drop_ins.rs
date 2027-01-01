// SPDX-License-Identifier: Apache-2.0

//! What this project lays over a unit it did not write, or a unit's links:
//! a package's daemon hardened, a unit enabled, aliased or disabled, made a
//! check of the boot's assessment, its conditions said over, what it runs
//! changed, what a slice may hold together, and what a unit upholds -- each
//! in a drop-in or a link of this project's own, the package's unit as it
//! was shipped (§12a).

use atomos_config::expectations::{
    CREDENTIALS_DROP_IN, HARDENING_DROP_IN, STOPPED_DROP_IN, STOPPED_SAYS, VARLINK_DROP_IN,
};
use atomos_config::layers::Layer;
use atomos_config::schema::update::FALLBACK;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::{Error, ModuleId};
use atomos_modulekit::rootfs::Rootfs;
use atomos_program_manifest::{AddressFamily, Alone, BASELINE, Capability, Memory, Root, Variable};
use atomos_unit_file::UnitFile;
use atomos_unit_file::written::{Line, Part, Unit, command_line, literal};

use super::sayable::{is_condition, not_by_its_path, sayable_value};
use super::{DIRECTORY, ID, PACKAGED, doing, text_or_refusal};
use crate::systemfile::SystemFile;

/// A daemon a package ships, and what it can live with (Q-091).
///
/// Every unit this project **writes** carries the baseline. One a package
/// ships is the package's, and stays as it is (§12a) -- so the baseline is laid
/// over it in a drop-in of this project's, which changes not what the daemon
/// does but what it may do once something has talked it into doing something
/// else. What it is granted on top -- the capabilities it keeps, where it
/// writes, the devices it opens -- is a positive grant like a service's, and a
/// baseline directive it cannot live under is lifted by name with the reason,
/// like §15.6's exceptions: all of it written into the drop-in, a line each.
#[derive(Debug, Clone, Copy)]
pub struct Daemon<'a> {
    /// The unit, as its package named it: `unbound.service`.
    pub unit: &'a str,
    /// The layer it stands in, and so the slice it runs in (decision 0152):
    /// said for every daemon, as nothing a package ships knows atomos's
    /// layers.
    pub layer: Layer,
    /// What it may hold while it runs, where it runs beyond its start
    /// (decision 0411 item 8): its tasks and its memory, each with why, in
    /// the drop-in. `None` for one that ends once it has started, as its
    /// package's unit says (`Type=oneshot`): nothing of it is left running
    /// to bound. The build refuses `None` for a daemon whose package's unit
    /// in the image says any other type, or none -- systemd's `simple` --,
    /// or that the image has no unit of.
    pub bounds: Option<Bounds<'a>>,
    /// What it is given that may be a secret: the paths it reads, writes
    /// or is told that may hold one, and the secrets other daemons hand it.
    /// Where it holds one by the rule a program of atomos's own is decided
    /// by, none of its memory leaves it ([`Given`]).
    pub given: &'a [Given<'a>],
    /// Why it runs, and why each grant below: a line each, in the drop-in.
    pub because: &'a [&'a str],
    /// The socket families it opens, of the one list of them
    /// ([`AddressFamily`]).
    pub families: &'a [AddressFamily],
    /// What it keeps of root's power, and nothing else.
    pub capabilities: &'a [Capability],
    /// Who it runs as: an account of its own, or root for one of the cases
    /// of a package's daemon's in the closed list (§12b).
    pub user: DaemonUser<'a>,
    /// Where it writes, beside what systemd makes for it.
    pub writes: &'a [&'a str],
    /// The directory under `/run` systemd makes for it, if it has one: kept
    /// when the daemon stops, as the directory it made itself would be, so
    /// that a restart finds what it left there.
    pub runtime: Option<&'a str>,
    /// Which of its directories are its own alone to enter, as a service's
    /// are said ([`Alone`]): the one under `/run` where it holds a secret,
    /// as a machine's host key (`RuntimeDirectoryMode=0700`), the one it
    /// keeps where its names are nobody else's business
    /// (`StateDirectoryMode=0700`). None, by default.
    pub alone: Alone,
    /// The directory under `/var/lib` systemd makes for it and gives its
    /// account, if it has one: where it keeps what outlives a restart -- and,
    /// where a pool's dataset is mounted there, a boot.
    pub state: Option<&'a str>,
    /// The mode its package gives the directory its unit names in
    /// `ConfigurationDirectory=`, where that is not systemd's 0755: told to
    /// systemd, which otherwise says at every start that the two differ, and
    /// leaves the package's as it is.
    pub configuration_mode: Option<u32>,
    /// The devices it opens, as `DeviceAllow=` takes them; none at all is
    /// `PrivateDevices`, which is the usual answer.
    pub devices: &'a [&'a str],
    /// System calls beyond `@system-service` it makes, by group: `@clock`.
    pub system_calls: &'a [&'a str],
    /// Baseline directives it cannot live under, each with why.
    pub lifted: &'a [(&'a str, &'a str)],
}

/// Who a package's daemon runs as ([`Daemon::user`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonUser<'a> {
    /// The account of its own its package makes, by name: told to systemd,
    /// and the capabilities it keeps handed to it (`AmbientCapabilities=`,
    /// reset first like every list) -- a process that is not root holds
    /// none otherwise. Its group stays its unit's. Never `root`.
    Account(&'a str),
    /// root, as its package's unit runs it, for one of the closed list's
    /// cases of a package's daemon ([`Root::packaged`]), said in the
    /// drop-in: a local socket only where the case answers or asks over
    /// one, netlink only where it hears the kernel, and the network only
    /// where it reaches it ([`Root::reaches_the_network`]).
    Root(Root),
}

/// What a package's daemon or service is given that may be a secret
/// ([`Daemon::given`], [`place`]). Whether it holds one is decided by the
/// rule a program of atomos's own is
/// ([`atomos_program_manifest::ProgramManifest::holds_a_secret`]): a secret
/// handed to it, as a credential handed to a program is one, or a path
/// [`atomos_program_manifest::reaches_a_secret`] says reaches one. One that
/// holds a secret says so in its drop-in, and none of its memory goes to a
/// swap device or the kernel's compressed cache of one, nor to a core dump
/// (`MemorySwapMax=0`, `MemoryZSwapMax=0`, `LimitCORE=0`), each of which
/// would leave the secret on a device root reads (decision 0411 item 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Given<'a> {
    /// A file or a socket it reads, writes or is told by its configuration:
    /// a secret where [`atomos_program_manifest::reaches_a_secret`] says it
    /// reaches one -- a key file, or the keyring's sockets.
    Path(&'a str),
    /// A secret handed to it by another over the bus, or one it makes
    /// with each of its peers, by what it is and who hands it: a line of
    /// the drop-in, after `It holds `.
    Handed(&'a str),
}

/// What in `given` a drop-in cannot say as it was given, if anything: a
/// path that is not absolute or holds a space or a control character, and
/// a secret said in no words or in more than one line.
fn unsayable_given(given: &[Given<'_>]) -> Option<String> {
    given.iter().find_map(|given| match *given {
        Given::Path(path) => {
            let listed = path.trim_start_matches('-').starts_with('/')
                && !path.chars().any(|c| c.is_whitespace() || c.is_control());
            (!listed).then(|| format!("{path:?} is not a path a secret is given by"))
        }
        Given::Handed(what) => {
            let said =
                !what.is_empty() && !what.chars().any(char::is_control) && !what.ends_with('\\');
            (!said).then(|| format!("the secret {what:?} is not said in one line"))
        }
    })
}

/// Whether a daemon given `given` and writing `writes` holds a secret, by
/// the rule of a program of atomos's own
/// ([`atomos_program_manifest::ProgramManifest::holds_a_secret`]): one is
/// handed to it, or a path it reaches reaches one
/// ([`atomos_program_manifest::reaches_a_secret`]).
fn holds_a_secret(given: &[Given<'_>], writes: &[&str]) -> bool {
    given.iter().any(|given| matches!(given, Given::Handed(_)))
        || secret_paths(given, writes).next().is_some()
}

/// The paths of those a daemon is given and writes that reach a secret
/// ([`atomos_program_manifest::reaches_a_secret`]).
fn secret_paths<'a>(
    given: &'a [Given<'a>],
    writes: &'a [&'a str],
) -> impl Iterator<Item = &'a str> {
    given
        .iter()
        .filter_map(|given| match given {
            Given::Path(path) => Some(*path),
            Given::Handed(_) => None,
        })
        .chain(writes.iter().copied())
        .filter(|path| atomos_program_manifest::reaches_a_secret(path))
}

/// Close `part`, a drop-in's `[Service]`, with what keeps the secret of a
/// daemon given `given` and writing `writes` in its memory, where it holds
/// one ([`holds_a_secret`]): what it holds and what it reaches, a line
/// each, then the lines a unit of atomos's own that holds one says
/// ([`super::UNSWAPPED`]).
fn with_secrets_kept(part: &mut Part, given: &[Given<'_>], writes: &[&str]) {
    if !holds_a_secret(given, writes) {
        return;
    }
    for given in given {
        if let Given::Handed(what) = given {
            part.comment(format!("It holds {what}."));
        }
    }
    for path in secret_paths(given, writes) {
        part.comment(format!(
            "It reaches {path}, a key file or a socket of the keyring's."
        ));
    }
    part.comment(
        "Its memory holds a secret: none of it swapped, none of it dumped (decision 0411 item 8).",
    );
    for (directive, value) in super::UNSWAPPED {
        part.directive(directive, value);
    }
}

/// Why a package's daemon or service, of its package's unit's text
/// `packaged`, cannot go without bounds, where it is given none: its
/// package's unit runs beyond its start -- any `Type=` but `oneshot`, and
/// none, systemd's `simple` -- or the image has no unit of its package's to
/// say it does not. Every one that runs on is bounded in its tasks and its
/// memory (decision 0411 item 8), so one given none is refused rather than
/// written unbounded.
fn runs_on_unbounded(bounds: Option<&Bounds<'_>>, packaged: &str) -> Option<String> {
    if bounds.is_some() {
        return None;
    }
    if packaged.is_empty() {
        return Some(
            "it is given no bounds, and the image has no unit of its package's to say it ends \
             once started (Type=oneshot): one that runs beyond its start is bounded in its tasks \
             and its memory (decision 0411 item 8)"
                .to_owned(),
        );
    }
    // A package's unit systemd loads nothing of says no type: `simple`.
    let shipped = UnitFile::read(packaged).unwrap_or_default();
    let kind = shipped.last("Service", "Type").unwrap_or("simple");
    (kind != "oneshot").then(|| {
        format!(
            "it is given no bounds, and its package's unit runs beyond its start \
             (Type={kind}): one that does is bounded in its tasks and its memory (decision 0411 \
             item 8)"
        )
    })
}

/// What a package's daemon that runs beyond its start may hold while it
/// runs (decision 0411 item 8): its tasks, and its memory throttled above
/// its need -- each sized from what the daemon does and said with why in
/// the drop-in that confines it ([`Daemon::bounds`]) or places it
/// ([`place`]).
///
/// A throttle and never an end (`MemoryMax=`): systemd stops a whole unit
/// once the kernel ends one of its processes for its memory
/// (`OOMPolicy=stop`, its default), so an end would take the daemon's
/// service with whatever filled it -- the network, the administrators' way
/// in. Each daemon here bounds what hostile input makes it hold itself:
/// `sshd` the connections it holds before they log in, a radio's daemon
/// the devices in range it keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds<'a> {
    /// The most tasks it holds (`TasksMax=`), or what its start holds
    /// ([`atomos_config::layers::start_tasks`]) where that is more, as the
    /// drop-in's settings over its package's unit say -- the build sums it
    /// for the workload's bound (decision 0152 §4).
    pub tasks: u32,
    /// What its memory is throttled above (`MemoryHigh=`), in bytes, a
    /// whole number of mebibytes: its need with the margin
    /// [`atomos_program_manifest::spared`] gives it, at least what the
    /// image's requirements count it by where they count it.
    pub throttle: u64,
    /// Why the two are what they are, a line each, in the drop-in beside
    /// them.
    pub because: &'a [&'a str],
}

/// A mebibyte, the step a throttle is said in.
const MEBIBYTE: u64 = 1 << 20;

/// What in `bounds` a drop-in cannot say as it was given, if anything: no
/// reason, a reason that is not one line, a bound of nothing, or a throttle
/// that is no whole number of mebibytes.
fn unsayable_bounds(bounds: &Bounds<'_>) -> Option<String> {
    if bounds.because.is_empty() {
        return Some("bounds without why".to_owned());
    }
    if let Some(line) = bounds
        .because
        .iter()
        .find(|line| line.chars().any(char::is_control) || line.ends_with('\\'))
    {
        return Some(format!("{line:?} is not one line"));
    }
    if bounds.tasks == 0 {
        return Some("TasksMax=0 is no bound: systemd reads it as none".to_owned());
    }
    (bounds.throttle == 0 || !bounds.throttle.is_multiple_of(MEBIBYTE)).then(|| {
        format!(
            "a throttle of {} bytes is no whole number of mebibytes above nought",
            bounds.throttle
        )
    })
}

/// The text of `unit` as its package shipped it, as systemd reads it under
/// a drop-in: none where the image has no such unit.
fn package_s_unit(rootfs: &Rootfs, unit: &str) -> String {
    rootfs
        .read(&format!("{}/{unit}", super::PACKAGED))
        .map_or_else(String::new, |bytes| {
            String::from_utf8_lossy(bytes).into_owned()
        })
}

/// Close `part`, a drop-in's `[Service]` over the package's unit
/// `packaged`, with `bounds`: why, then its tasks -- or what its start
/// holds where that is more, as the drop-in's settings over the package's
/// unit say them (decision 0152 §4) -- and its throttle.
fn with_bounds(part: &mut Part, bounds: &Bounds<'_>, packaged: &str) {
    // A package's unit systemd loads nothing of says nothing.
    let shipped = UnitFile::read(packaged).unwrap_or_default();
    let said: &Part = part;
    let start = atomos_config::layers::start_tasks(|key| {
        last(said, key)
            .or_else(|| shipped.last("Service", key))
            .map(str::to_owned)
    });
    for line in bounds.because {
        part.comment(*line);
    }
    part.comment(Memory::Throttled(bounds.throttle).because())
        .directive("TasksMax", u64::from(bounds.tasks).max(start).to_string())
        .directive("MemoryHigh", format!("{}M", bounds.throttle / MEBIBYTE));
}

/// Whether root for `case` may open a socket of `family`: a local one where
/// the case says why, netlink where it hears the kernel, any other where it
/// reaches the network (§12b).
fn root_opens(case: Root, family: AddressFamily) -> bool {
    match family {
        AddressFamily::Unix => case.local_sockets(),
        AddressFamily::Netlink => case.hears_the_kernel(),
        _ => case.reaches_the_network(),
    }
}

/// What in a daemon's description a drop-in cannot say as it was given, if
/// anything: [`unsayable`]'s counterpart for [`harden`].
pub(super) fn unsayable_daemon(daemon: &Daemon<'_>) -> Option<String> {
    if !daemon.unit.ends_with(".service")
        || !daemon
            .unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
    {
        return Some("not a service's name".to_owned());
    }
    if let Some(line) = daemon
        .because
        .iter()
        .chain(daemon.lifted.iter().map(|(_, why)| why))
        .find(|line| line.chars().any(char::is_control))
    {
        return Some(format!("{line:?} is not one line"));
    }
    // A list of paths is split at whitespace and resolves no escapes.
    if let Some(path) = daemon.writes.iter().find(|path| {
        !path.starts_with('/') || path.chars().any(|c| c.is_whitespace() || c.is_control())
    }) {
        return Some(format!("{path:?} is not a path a unit can list"));
    }
    if let Some(device) = daemon
        .devices
        .iter()
        .find(|device| device.chars().any(char::is_control) || device.split(' ').count() != 2)
    {
        return Some(format!("{device:?} is not a device and its access"));
    }
    if let Some((directive, _)) = daemon
        .lifted
        .iter()
        .find(|(directive, _)| !BASELINE.iter().any(|(baseline, _)| baseline == directive))
    {
        return Some(format!("{directive} is not the baseline's to lift"));
    }
    // A directory systemd makes is one name under its parent.
    if let Some(name) = daemon.runtime.iter().chain(&daemon.state).find(|name| {
        name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    }) {
        return Some(format!("{name:?} is not a directory's name"));
    }
    if let Some(mode) = daemon.configuration_mode.filter(|mode| *mode > 0o7777) {
        return Some(format!("{mode:o} is not a directory's mode"));
    }
    // A directory root's alone that is none would leave what the daemon
    // keeps there wherever it wrote it, open to everybody.
    if daemon.alone.runtime && daemon.runtime.is_none() {
        return Some("root's alone, a directory under /run it names none of".to_owned());
    }
    if daemon.alone.state && daemon.state.is_none() {
        return Some("its own alone, a directory it keeps it names none of".to_owned());
    }
    if let Some(problem) = daemon
        .bounds
        .as_ref()
        .and_then(unsayable_bounds)
        .or_else(|| unsayable_given(daemon.given))
    {
        return Some(problem);
    }
    match daemon.user {
        DaemonUser::Account(user)
            if user.is_empty()
                || user == "root"
                || !user
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') =>
        {
            Some(format!(
                "{user:?} is not the name of an account of its own: root is one of the closed \
                 list's cases (§12b)"
            ))
        }
        DaemonUser::Root(case) if !case.packaged() => Some(format!(
            "{case:?} is a case of a unit atomos writes, not of a daemon a package ships (§12b)"
        )),
        DaemonUser::Root(case) => daemon
            .families
            .iter()
            .find(|family| !root_opens(case, **family))
            .map(|family| {
                format!(
                    "it runs as root for {case:?} and may open {}, which its case does not say \
                     why it opens: root reaches no network, and a local socket or netlink only \
                     where its case says why (§12b)",
                    family.word()
                )
            }),
        DaemonUser::Account(_) => None,
    }
}

/// Close `part`, a drop-in's `[Service]` over the package's unit
/// `packaged`, with its ceiling: derived from the two, as systemd reads
/// them. A text that cannot be said is refused where it is written, and
/// says no ceiling.
fn with_ceiling(part: &mut Part, packaged: &str) {
    if let Ok(said) = super::unit_of([part.clone()]).text() {
        part.directive(
            atomos_config::expectations::CEILING,
            super::exposure::exposure(&[packaged, &said]).to_string(),
        );
    }
}

/// The directories systemd makes for `daemon` and gives its account, each
/// its own alone where it says so ([`Alone`]), and the mode of its
/// configuration's.
fn directories(part: &mut Part, daemon: &Daemon<'_>) {
    if let Some(runtime) = daemon.runtime {
        part.directive("RuntimeDirectory", runtime)
            .directive("RuntimeDirectoryPreserve", "yes");
        if daemon.alone.runtime {
            part.directive("RuntimeDirectoryMode", "0700");
        }
    }
    if let Some(state) = daemon.state {
        part.directive("StateDirectory", state);
        if daemon.alone.state {
            part.directive("StateDirectoryMode", "0700");
        }
    }
    if let Some(mode) = daemon.configuration_mode {
        part.directive("ConfigurationDirectoryMode", format!("{mode:04o}"));
    }
}

/// Lay the baseline over a daemon a package ships, in a drop-in.
///
/// Every list it writes starts with an empty assignment: systemd merges a
/// drop-in's list with the unit's -- the capability sets by union -- so
/// without the reset a package's wider grant would survive under this one.
///
/// # Errors
///
/// [`Error::Unsupported`] for a unit name that is not one, a reason that is
/// not one line, a path or a device a unit cannot list, a mode no directory
/// has, a mask no mode has or one `UMask` also lifted, a lift of a
/// directive the baseline does not have, a directory its own alone
/// ([`Alone`]) where the daemon has none, bounds without a reason of one
/// line, of no task or throttled at no whole number of mebibytes, no bounds
/// for a daemon whose package's unit runs beyond its start or that the image
/// has no unit of, or a path or a secret given that a drop-in cannot say
/// ([`Given`]); [`Error::Tree`], naming the drop-in.
pub fn harden(rootfs: &mut Rootfs, daemon: &Daemon<'_>) -> Result<(), Error> {
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the hardening of {}: {problem}", daemon.unit),
    };
    if let Some(problem) = unsayable_daemon(daemon) {
        return Err(refused(problem));
    }
    // The package's unit this drop-in lies over, as systemd reads the two.
    let packaged = package_s_unit(rootfs, daemon.unit);
    if let Some(problem) = runs_on_unbounded(daemon.bounds.as_ref(), &packaged) {
        return Err(refused(problem));
    }

    let mut part = Part::new("Service");
    for line in daemon.because {
        part.comment(*line);
    }
    part.comment("")
        .comment("The unit is not atomos's -- a package's, or a generator's; this is the baseline")
        .comment(
            "every unit of atomos's carries (§12), and what this daemon is granted on top of it.",
        );
    // The layer's slice, as every unit atomos writes is placed, and the
    // weight the kernel kills its layer's processes by (decision 0152).
    let weight = daemon.layer.oom_score_adjust().to_string();
    part.directive("Slice", daemon.layer.slice());
    part.directive("OOMScoreAdjust", weight);
    for (directive, value) in BASELINE {
        if daemon.lifted.iter().any(|(lifted, _)| lifted == directive) {
            continue;
        }
        // The baseline's lists, reset like every other: the first system
        // call filter systemd reads decides whether the list allows or denies,
        // and a package's deny list read first would turn the baseline's
        // allow list into calls taken back out of it.
        if matches!(*directive, "SystemCallFilter" | "SystemCallArchitectures") {
            part.directive(*directive, "");
        }
        part.directive(*directive, *value);
    }
    for group in daemon.system_calls {
        part.directive("SystemCallFilter", *group);
    }
    let families: Vec<&str> = daemon.families.iter().map(|family| family.word()).collect();
    part.directive("RestrictAddressFamilies", "")
        .directive("RestrictAddressFamilies", families.join(" "));
    let mut capabilities = daemon.capabilities.to_vec();
    capabilities.sort_unstable();
    capabilities.dedup();
    let kept: Vec<&str> = capabilities.iter().map(|c| c.directive()).collect();
    part.directive("CapabilityBoundingSet", "")
        .directive("CapabilityBoundingSet", kept.join(" "));
    match daemon.user {
        DaemonUser::Account(user) => {
            part.directive("User", user)
                .directive("AmbientCapabilities", "")
                .directive("AmbientCapabilities", kept.join(" "));
        }
        // As its package's unit runs it, and why.
        DaemonUser::Root(case) => {
            part.comment(format!("As root (§12b): this daemon {}.", case.because()));
        }
    }
    part.directive("ReadWritePaths", "");
    if !daemon.writes.is_empty() {
        part.directive("ReadWritePaths", daemon.writes.join(" "));
    }
    // Under the baseline's closed policy.
    part.directive("DeviceAllow", "");
    if daemon.devices.is_empty() {
        // Nothing a daemon of a package's touches is a device of the machine's.
        part.directive("PrivateDevices", "yes");
    }
    for device in daemon.devices {
        part.directive("DeviceAllow", *device);
    }
    directories(&mut part, daemon);
    if let Some(bounds) = &daemon.bounds {
        with_bounds(&mut part, bounds, &packaged);
    }
    with_secrets_kept(&mut part, daemon.given, daemon.writes);
    for (directive, why) in daemon.lifted {
        part.comment(format!(
            "Lifted from the baseline: {directive}, because {why}."
        ));
    }
    with_ceiling(&mut part, &packaged);
    let mut drop_in = Unit::new();
    drop_in.push(part);

    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{}.d/{HARDENING_DROP_IN}", daemon.unit),
            contents: text_or_refusal(&drop_in, &format!("the hardening of {}", daemon.unit))?,
            because: format!("the hardening of {} (Q-091)", daemon.unit),
        },
    )
}

/// Run `unit`, a unit of a package's among the people's units
/// ([`super::person::DIRECTORY`]), in every person's service manager,
/// started with `target` there -- PipeWire's with `default.target`: what
/// [`super::presets::enable`] is for the machine's. The package's script
/// enables it for everybody as it is installed, under `/etc/systemd/user`,
/// and the package facility takes that back
/// ([`super::presets::take_back_for_people`], Q-398); the module that runs
/// it enables it here, where it is the builder's record. The link is the
/// image's own, beside the unit under `/usr`, as every unit and drop-in an
/// image lays for a person's manager is (decision 0219 point 3): `/etc` is
/// what a machine says of itself.
///
/// # Errors
///
/// [`Error::Tree`] naming the link.
pub fn enable_for_people(rootfs: &mut Rootfs, unit: &str, target: &str) -> Result<(), Error> {
    super::link_unit(
        rootfs,
        &enabled_for_people(unit, target),
        &format!("../{unit}"),
    )
    .map_err(doing(format!(
        "enabling {unit} for {target} of every person's service manager"
    )))
}

/// Where [`enable_for_people`] puts the link that starts `unit` with
/// `target`.
#[must_use]
pub fn enabled_for_people(unit: &str, target: &str) -> String {
    format!("{}/{target}.wants/{unit}", super::person::DIRECTORY)
}

/// A check of the boot's assessment (Q-383, decision 0078), as the module
/// that makes it declares it: the unit, and what it is ordered after beyond
/// what its own unit says -- its real dependency, each a [`Prerequisite`].
/// The one place a check's order is said, so that a check never stands in
/// for a missing order by starting again: its first start is its verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootCheck<'a> {
    /// The unit: one of this project's, where `install` wrote it, or else
    /// one a package shipped.
    pub unit: &'a str,
    /// What it needs before it starts and its own unit does not order it
    /// after; none for a check whose unit is ordered on all it needs.
    pub prerequisites: &'a [Prerequisite],
    /// The file its program leaves on its passing verdict alone, and takes
    /// away before it judges, which `boot-complete.target` asserts
    /// (`AssertPathExists=`): for a check alone in a PID namespace of its
    /// own, whose unit systemd 257 may count as done while its program
    /// still runs (roadmap M9.101) -- the version marked good on the
    /// check's own pass, never on its unit's state. None for a check whose
    /// unit's result is its verdict.
    pub passed: Option<&'a str>,
}

/// What a check of the boot's assessment needs before it starts, which
/// [`BOOT_CHECK`] has it wanted and ordered after (systemd.unit(5),
/// `Wants=` and `After=`): a device, or a state of the machine, that comes
/// at its own pace -- the check judged once it is there, never started
/// before it and tried again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prerequisite {
    /// The TPM, for a check that reads it: `tpm2.target`, which
    /// systemd-tpm2-generator orders after the device of a TPM the firmware
    /// announced (systemd.special(7)), and the resource manager's own
    /// device, `/dev/tpmrm0`, the one a check opens -- each waited for up
    /// to systemd's device timeout, after which the check starts all the
    /// same, as `Wants=` has it, and finds no TPM to read.
    Tpm,
}

impl Prerequisite {
    /// The units it is, wanted and ordered after.
    const fn units(self) -> &'static [&'static str] {
        match self {
            Self::Tpm => &["tpm2.target", "dev-tpmrm0.device"],
        }
    }
}

/// The value of the last directive `key` in `part`, as the drop-in says it
/// so far: none where nothing in it sets it.
fn last<'a>(part: &'a Part, key: &str) -> Option<&'a str> {
    part.lines().iter().rev().find_map(|line| match line {
        Line::Directive { name, value } if name == key => Some(value.as_str()),
        Line::Directive { .. } | Line::Comment(_) | Line::Blank => None,
    })
}

/// Make a unit the image already has a check of the boot's assessment
/// (Q-383, decision 0078): `boot-complete.target` requires it, as
/// `systemctl add-requires boot-complete.target <unit>` makes it, and is
/// ordered after it by a drop-in of the unit's own, [`BOOT_CHECK`]. A
/// target is ordered after what it requires by the unit's default
/// dependencies alone, which a unit of `DefaultDependencies=no` --
/// `nftables.service` -- does not have: the target, and with it the version
/// marked good, would otherwise be reached before the check finished, or
/// failed. The same drop-in orders the check after its
/// [`BootCheck::prerequisites`], and has it start the fallback where it
/// fails, as `failed` says.
///
/// Its first verdict stands: the drop-in gives it no `Restart=` and no
/// start limit, and leaves `RestartMode=` at systemd's `normal`, so that
/// the first failure passes through the failed state -- failing the
/// target's start and starting `OnFailure=` -- whatever restarts its unit
/// asks for. A daemon's own `Restart=` stays the daemon's: it starts a
/// daemon that crashed again, and never turns a failed check into a passed
/// one. What a check needs comes before it, never a retry in its place: a
/// version on trial whose check fails falls back at once, rather than wait
/// for a fault that does not pass.
///
/// Where the check says a file of its own is its pass
/// ([`BootCheck::passed`]), a drop-in of the target's has it asserted
/// there, `passed_at`: an assertion PID 1 judges itself as it starts the
/// target, which fails the target's start where the file is not there --
/// `systemd-bless-boot` then marks nothing, and the version on trial is
/// started again by its fallback's deadline. A pass that is no absolute
/// path, or that a unit file would not say as it is -- a line's end, a
/// space, a specifier's `%` -- is refused.
///
/// For the units that something the configuration names cannot do without,
/// each said by the module that runs it, where it enables it -- the updates
/// module's page lists them.
/// A version on trial whose such unit fails to start does not reach the
/// target, is never marked good by `systemd-bless-boot`, and falls back. On
/// an ordinary start of a version marked good, nothing pulls the target in,
/// and the unit failing is a unit failed: an alert, never a fallback.
///
/// # Errors
///
/// [`Error::Tree`] naming the link or the drop-in.
pub fn boot_check(
    rootfs: &mut Rootfs,
    module: ModuleId,
    check: &BootCheck<'_>,
    failed: Failed,
) -> Result<(), Error> {
    let unit = check.unit;
    // The unit where it is: one of this project's, installed before -- and
    // linked relatively, as `install` links what it enables, so that the
    // link still points at it in a tree mounted elsewhere -- or the
    // package's, by its absolute path, as `systemctl add-requires` links it.
    let target = if rootfs.exists(&format!("{DIRECTORY}/{unit}")) {
        format!("../{unit}")
    } else {
        format!("{PACKAGED}/{unit}")
    };
    super::enable_own(
        rootfs,
        module,
        (
            &format!("{DIRECTORY}/boot-complete.target.requires/{unit}"),
            &target,
        ),
        format!("making {unit} a check boot-complete.target waits for"),
    )?;
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{unit}.d/{BOOT_CHECK}"),
            contents: text_or_refusal(&check.drop_in(failed), &format!("the check {unit}"))?,
            because: format!("{unit}, a check boot-complete.target is ordered after"),
        },
    )?;
    let Some(passed) = check.passed else {
        return Ok(());
    };
    if !passed.starts_with('/') || !sayable_value(passed) || passed.contains([' ', '%']) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the pass of {unit}, {passed:?}, is no absolute path a unit says as it is"
            ),
        });
    }
    let mut asserted = Part::new("Unit");
    asserted.directive("AssertPathExists", passed);
    let mut drop_in = Unit::new();
    drop_in.push(asserted);
    super::write_unit(
        rootfs,
        &SystemFile {
            path: passed_at(unit),
            contents: text_or_refusal(&drop_in, &format!("the pass of {unit}"))?,
            because: format!("boot-complete.target, reached on the pass {unit} leaves alone"),
        },
    )
}

/// The drop-in of `boot-complete.target` that asserts the pass of the check
/// `unit` ([`BootCheck::passed`]).
fn passed_at(unit: &str) -> String {
    format!("{DIRECTORY}/boot-complete.target.d/{unit}.conf")
}

impl BootCheck<'_> {
    /// Its [`BOOT_CHECK`], where its failure is `failed`: ordered before
    /// the target, the fallback where it falls back, and its prerequisites
    /// wanted and ordered after -- and nothing else.
    fn drop_in(&self, failed: Failed) -> Unit {
        let mut ordered = Part::new("Unit");
        ordered.directive("Before", "boot-complete.target");
        if failed == Failed::FallsBack {
            ordered.directive("OnFailure", FALLBACK);
        }
        let needed: Vec<&str> = self
            .prerequisites
            .iter()
            .flat_map(|prerequisite| prerequisite.units().iter().copied())
            .collect();
        if !needed.is_empty() {
            let needed = needed.join(" ");
            ordered
                .directive("Wants", needed.as_str())
                .directive("After", needed);
        }
        super::unit_of([ordered])
    }
}

/// What [`boot_check`] writes for `check`: the link that makes
/// `boot-complete.target` require it, its drop-in, the target's drop-in
/// that asserts its pass where it has one, and the preset's line that
/// enables it -- what a step that makes a check says it writes.
#[must_use]
pub fn made_a_boot_check(check: &BootCheck<'_>) -> Vec<Place> {
    let unit = check.unit;
    [
        Some(Place::path(format!(
            "{DIRECTORY}/boot-complete.target.requires/{unit}"
        ))),
        Some(Place::path(format!("{DIRECTORY}/{unit}.d/{BOOT_CHECK}"))),
        check.passed.map(|_| Place::path(passed_at(unit))),
        Some(Place::path(super::presets::PRESET)),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// What a check of the boot's assessment that failed -- for good, as its
/// first verdict stands ([`boot_check`]) -- does beside holding
/// `boot-complete.target` back (decision 0078): a choice of the
/// configuration's, which each step that makes a check carries as an input
/// ([`Failed::declared`]), so that a check kept from an earlier build is
/// kept with what it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failed {
    /// Nothing more: the unit failed, an alert. A machine whose boots
    /// nobody counts, as no administrator signs versions for it.
    Said,
    /// The machine started again at once, a try counted off, where the
    /// version that runs is on trial (`OnFailure=` the updater's fallback,
    /// whose own condition leaves a version marked good running): rather
    /// than wait out the trial window for nothing. A machine an
    /// administrator signs versions for (decisions 0067, 0078).
    FallsBack,
}

/// The input of a step that makes a check, [`Failed`] as a word.
const FAILED: &str = "a check that fails for good";

/// What a service atomos writes does as it fails, where it fails as a
/// boot's check does: the one word the configuration says, for a check laid
/// over a package's unit and a unit of atomos's alike (decision 0152 §7).
impl From<Failed> for super::Failing {
    fn from(failed: Failed) -> Self {
        match failed {
            Failed::Said => Self::Said,
            Failed::FallsBack => Self::FallsBack,
        }
    }
}

impl Failed {
    /// What a failed check does on a machine of `config`.
    #[must_use]
    pub fn of(config: &atomos_config::schema::Config) -> Self {
        if config.published.is_some() {
            Self::FallsBack
        } else {
            Self::Said
        }
    }

    /// `step`, carrying what a failed check does on a machine of `config`.
    #[must_use]
    pub fn carried(
        step: atomos_modulekit::step::Step,
        config: &atomos_config::schema::Config,
    ) -> atomos_modulekit::step::Step {
        Self::of(config).carry(step)
    }

    /// `step`, carrying this: what [`Self::carried`] gives a step once the
    /// configuration has said which.
    #[must_use]
    pub fn carry(self, step: atomos_modulekit::step::Step) -> atomos_modulekit::step::Step {
        step.with(FAILED, self.word())
    }

    /// What `step` carries.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a step that carries none, or a word the
    /// planner does not write.
    pub fn declared(step: &atomos_modulekit::step::Step) -> Result<Self, Error> {
        match step.inputs.get(FAILED).map(String::as_str) {
            Some("is said") => Ok(Self::Said),
            Some("falls back") => Ok(Self::FallsBack),
            other => Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "a step that makes a check of the boot's assessment carries {other:?} for \
                     what a failed one does, which the planner does not write"
                ),
            }),
        }
    }

    /// The word a step carries it as.
    fn word(self) -> &'static str {
        match self {
            Self::Said => "is said",
            Self::FallsBack => "falls back",
        }
    }
}

/// The drop-in [`boot_check`] orders a check before `boot-complete.target`
/// by.
pub const BOOT_CHECK: &str = "10-atomos-boot-check.conf";

/// What a unit the image already has asks before it starts, said over again
/// by this image.
///
/// A drop-in can add a condition but cannot take one away, except by
/// resetting the lot: an empty `Condition…=` line clears every condition the
/// unit had, of every kind. So a caller states the whole set the unit is to
/// ask from then on, and the reset is written for it -- a condition the package
/// had and the caller did not repeat is gone because the caller left it out,
/// never because of which kind happened to be reset.
#[derive(Debug, Clone, Copy)]
pub struct Conditions<'a> {
    /// The unit, as its package named it: `sshd-keygen.service`.
    pub unit: &'a str,
    /// Why, written into the drop-in above the conditions, a line each.
    pub because: &'a [&'a str],
    /// Every condition the unit asks once the drop-in is read:
    /// `("ConditionPathExists", "!/run/atomos-ssh-host-key/ssh_host_ed25519_key")`.
    pub asked: &'a [(&'a str, &'a str)],
}

/// Lay [`Conditions`] over a unit the image already has, in a drop-in of this
/// project's own.
///
/// # Errors
///
/// [`Error::Unsupported`] for a unit name that is not one, a directive that
/// is not a condition, and a value or a reason a unit file cannot hold as it
/// was given; [`Error::Tree`], naming the drop-in.
pub fn condition(rootfs: &mut Rootfs, conditions: &Conditions<'_>) -> Result<(), Error> {
    let Conditions {
        unit,
        because,
        asked,
    } = *conditions;
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the conditions of {unit}: {problem}"),
    };
    // The name becomes a directory: a unit's characters and its type, nothing
    // that leaves the directory it is put in.
    if !unit.contains('.')
        || unit.starts_with('.')
        || !unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":-_.@\\".contains(&b))
    {
        return Err(refused("not a unit's name".to_owned()));
    }
    if let Some(line) = because
        .iter()
        .find(|line| line.chars().any(char::is_control))
    {
        return Err(refused(format!("{line:?} is not one line")));
    }

    let mut part = Part::new("Unit");
    for line in because {
        part.comment(*line);
    }
    part.comment("")
        .comment("An empty condition resets every condition the unit had, of every kind;")
        .comment("each one it is to ask is written again after it.")
        .directive("ConditionPathExists", "");
    for (directive, value) in asked {
        if !is_condition(directive) {
            return Err(refused(format!("{directive} is not a condition")));
        }
        if !sayable_value(value) {
            return Err(refused(format!(
                "{directive}={value:?} cannot be written as it is"
            )));
        }
        part.directive(*directive, literal(value));
    }
    let mut drop_in = Unit::new();
    drop_in.push(part);

    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{unit}.d/10-atomos.conf"),
            contents: text_or_refusal(&drop_in, &format!("the conditions of {unit}"))?,
            because: format!("the conditions of {unit}"),
        },
    )
}

/// What this image changes of a unit a package ships, beside its conditions
/// ([`Conditions`]): what systemd calls it, what it needs, is bound to and
/// starts after, what runs before its command, the command it runs, what
/// runs once that has or once it reloaded, what its stop runs, and the
/// credentials systemd gives it as it starts — in a drop-in of this project's own, the package's unit as it
/// was shipped (§12a).
///
/// A closed set of directives rather than lines a caller writes: the words of
/// a command are escaped as a service's are, and nothing here can lift the
/// unit's confinement — that is [`harden`]'s, which only adds to it.
#[derive(Debug, Clone, Copy)]
pub struct Changed<'a> {
    /// The unit, as its package named it: `sshd-keygen.service`.
    pub unit: &'a str,
    /// The drop-in, without `.conf`: `20-atomos-ed25519`. Read after the
    /// conditions' `10-atomos` and before the hardening's `90-atomos-hardening`.
    pub name: &'a str,
    /// The layer the service stands in (decision 0152), its slice said
    /// (`Slice=`) in place of the package's: a package's service atomos runs
    /// as shipped, placed as each unit of atomos's own is. `None` leaves it
    /// where it stands.
    pub slice: Option<Layer>,
    /// Why, written into the drop-in, a line each.
    pub because: &'a [&'a str],
    /// What systemd says the unit is, on the console and in the journal, in
    /// place of the package's words.
    pub description: Option<&'a str>,
    /// Units it cannot run without: started with it, and when one of them
    /// fails to start or is stopped, it is not started or is stopped too --
    /// which takes `after` naming them as well, or the two start side by side.
    pub requires: &'a [&'a str],
    /// Units it starts after, beside the package's.
    pub after: &'a [&'a str],
    /// Units it runs while they run, and no longer (`BindsTo=`): stopped
    /// when one stops for whatever reason -- a crash among them -- where
    /// [`Changed::requires`] follows a stop that was asked for alone; with
    /// `after` naming them, it does not start until they have.
    pub bound_to: &'a [&'a str],
    /// Units it would like started with it, and does not need (`Wants=`).
    pub wants: &'a [&'a str],
    /// Units whose stop and restart it follows (`PartOf=`): stopped when one
    /// is stopped, started again when one is -- and nothing else of theirs.
    pub part_of: &'a [&'a str],
    /// What runs before the command, in order, each word by word
    /// (`ExecStartPre=`): each runs to completion, and one that fails fails
    /// the start -- the command never runs.
    pub start_before: &'a [&'a [&'a str]],
    /// The command that replaces the package's, word by word: the program by
    /// its absolute path. Empty keeps the package's.
    pub start: &'a [&'a str],
    /// What runs once the command has, in order, each word by word.
    pub then: &'a [&'a [&'a str]],
    /// The commands that take the place of the package's stop, in order,
    /// each word by word (`ExecStop=`, the package's reset first, since a
    /// drop-in's commands are otherwise added after the unit's): each runs
    /// to completion before the next, and a command that fails or outlasts
    /// the unit's stop timeout ends the stop's commands there. Empty keeps
    /// the package's.
    pub stop: &'a [&'a [&'a str]],
    /// What systemd reads into the unit's own credential directory as it
    /// starts it: the credential's name, and where it is read from — a file,
    /// or a socket that answers with it. One the keyring gives makes the
    /// unit wait for the vault, and not start without it (Q-499).
    pub credentials: &'a [(&'a str, &'a str)],
    /// What its processes find in their environment beside what systemd sets
    /// for them: a [`Variable`], and its value -- one word, never a secret,
    /// which a credential is for.
    pub environment: &'a [(Variable, &'a str)],
    /// The groups its processes are in beside their account's own, by name:
    /// a socket another daemon opens to its group alone, which this one
    /// speaks to -- Kea's names to Unbound's control socket.
    pub groups: &'a [&'a str],
    /// What runs once its reload has, in order, each word by word, after
    /// the package's own: a reload of nftables' ruleset, which empties the
    /// firewall's sets, has them filled again.
    pub reloaded: &'a [&'a [&'a str]],
    /// Whether the package's reload is cleared (an empty `ExecReload=`)
    /// before what `reloaded` adds: a daemon whose configuration the image
    /// fixes and nothing reloads, whose package reloads it with a program
    /// the image does not carry -- smartmontools' `/bin/kill`.
    pub reload_cleared: bool,
    /// The directory under `/var/log` systemd gives the service in place of
    /// the package's (`LogsDirectory=`, its list emptied first) and its
    /// mode (`LogsDirectoryMode=`, which the emptied list takes back to
    /// systemd's `0755`): its name, one word, never a path -- a dataset's
    /// mountpoint, which systemd mounts first and gives the unit's group.
    /// `None` keeps the package's.
    pub logs: Option<(&'a str, u32)>,
}

/// Whether `unit` is a unit's name as systemd spells one.
pub(super) fn unit_name(unit: &str) -> bool {
    unit.contains('.')
        && !unit.starts_with('.')
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":-_.@\\".contains(&b))
}

/// What a drop-in of this project's over `unit` cannot say as it was given:
/// the unit's name, the drop-in's, and the lines said about it, each one
/// line.
fn unsayable_drop_in<'a>(
    unit: &str,
    name: &str,
    lines: impl IntoIterator<Item = &'a &'a str>,
) -> Option<String> {
    if !unit_name(unit) {
        return Some("not a unit's name".to_owned());
    }
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Some(format!(
            "{name:?} is not a drop-in's name: lower-case letters, digits and `-`"
        ));
    }
    lines
        .into_iter()
        .find(|line| line.chars().any(char::is_control) || line.ends_with('\\'))
        .map(|line| format!("{line:?} is not one line"))
}

/// The drop-in, without its directory or `.conf`, that places a package's unit in its
/// layer's slice.
pub const PLACED: &str = "40-atomos-layer";

/// Place a service a package ships, which a module runs as the package wrote
/// it -- neither written by atomos nor confined by [`super::harden`], each of
/// which says the slice itself -- in `layer`'s slice, in a drop-in of this
/// project's own; and, where it runs beyond its start, bound it there by
/// `bounds` (decision 0411 item 8). `None` for a service that ends once it
/// has started, as its package's unit says (`Type=oneshot`). Where what it
/// is `given` holds a secret, none of its memory leaves it, as a confined
/// daemon's does not ([`Given`]).
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is no service's, bounds a drop-in
/// cannot say ([`harden`]'s), no bounds for a service whose package's unit
/// runs beyond its start or that the image has no unit of, or a path or a
/// secret given that a drop-in cannot say; [`Error::Tree`], naming the
/// drop-in.
pub fn place(
    rootfs: &mut Rootfs,
    unit: &str,
    layer: Layer,
    bounds: Option<&Bounds<'_>>,
    given: &[Given<'_>],
) -> Result<(), Error> {
    change_bounded(
        rootfs,
        &Changed {
            unit,
            name: PLACED,
            slice: Some(layer),
            because: &[
                "The layer this service stands in (decision 0152): a package's unit,",
                "run as the package wrote it, placed as every unit of atomos's is.",
            ],
            description: None,
            requires: &[],
            after: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            start: &[],
            then: &[],
            credentials: &[],
            environment: &[],
            groups: &[],
            stop: &[],
            reloaded: &[],
            reload_cleared: false,
            logs: None,
        },
        Some(Placed { bounds, given }),
    )
}

/// What [`place`] says of a service beside its layer: its bounds, `None`
/// for one that ends once it has started, and what it is given that may be
/// a secret.
#[derive(Debug, Clone, Copy)]
struct Placed<'a> {
    /// Its bounds ([`Bounds`]).
    bounds: Option<&'a Bounds<'a>>,
    /// What it is given ([`Given`]).
    given: &'a [Given<'a>],
}

/// What a [`Changed`] cannot say as it was given, if anything.
fn unsayable_change(changed: &Changed<'_>) -> Option<String> {
    if let Some(problem) = unsayable_drop_in(
        changed.unit,
        changed.name,
        changed.because.iter().chain(changed.description.iter()),
    ) {
        return Some(problem);
    }
    if changed.slice.is_some() && !changed.unit.ends_with(".service") {
        return Some("a layer said of no service".to_owned());
    }
    if let Some(unit) = changed
        .requires
        .iter()
        .chain(changed.after)
        .chain(changed.bound_to)
        .chain(changed.wants)
        .chain(changed.part_of)
        .find(|unit| !unit_name(unit))
    {
        return Some(format!("{unit:?} is not a unit's name"));
    }
    let commands = std::iter::once(changed.start)
        .filter(|start| !start.is_empty())
        .chain(changed.start_before.iter().copied())
        .chain(changed.then.iter().copied())
        .chain(changed.stop.iter().copied())
        .chain(changed.reloaded.iter().copied());
    for command in commands {
        if let Some(problem) = not_by_its_path(command) {
            return Some(problem);
        }
        if let Some(word) = command.iter().find(|word| word.contains('\0')) {
            return Some(format!(
                "the command word {word:?} holds a NUL byte, where a program's argument ends"
            ));
        }
    }
    // A variable's name is one systemd sets by its type (`Variable`).
    if let Some((name, value)) = changed.environment.iter().find(|(_, value)| {
        value.is_empty()
            || value
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || "\"'\\$%".contains(c))
    }) {
        return Some(format!(
            "the environment's {name}={value:?} cannot be written: a value of one word without \
             quotes, a backslash, `$` or `%`"
        ));
    }
    if let Some(group) = changed.groups.iter().find(|group| !group_name(group)) {
        return Some(format!(
            "the group {group:?} is not a group's name: a lower-case letter or `_` first, then \
             lower-case letters, digits, `_` and `-`"
        ));
    }
    if let Some((logs, _)) = changed.logs.filter(|(logs, _)| !group_name(logs)) {
        return Some(format!(
            "the directory of its logs {logs:?} is not one name under /var/log: a lower-case \
             letter or `_` first, then lower-case letters, digits, `_` and `-`"
        ));
    }
    unloadable(changed.credentials.iter().copied())
}

/// Whether `name` is a group's name as Debian's `adduser` makes one.
pub(super) fn group_name(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// What a `LoadCredential=` line cannot say, of the credentials given: a
/// credential's name is printable without a slash or a colon, and it is read
/// from an absolute path.
pub(super) fn unloadable<'a>(
    mut credentials: impl Iterator<Item = (&'a str, &'a str)>,
) -> Option<String> {
    let (name, source) = credentials.find(|(name, source)| {
        name.is_empty()
            || *name == "."
            || *name == ".."
            || !name
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'/' && b != b':')
            || !source.starts_with('/')
            || source.chars().any(|c| c.is_whitespace() || c.is_control())
    })?;
    Some(format!(
        "the credential {name:?} from {source:?} cannot be written: a credential's name is \
         printable without a slash or a colon, and it is read from an absolute path"
    ))
}

/// What [`kept_on`] writes for `unit`: what a step that keeps a unit on
/// says it writes.
#[must_use]
pub fn keeping(unit: &str) -> Place {
    Place::path(format!("{DIRECTORY}/{unit}.d/{KEPT_ON}"))
}

/// The drop-in that keeps a unit of [`atomos_config::protection::held`]
/// on, beside the unit's own files and every other drop-in of it.
const KEPT_ON: &str = "10-atomos-kept-on.conf";

/// What the drop-in [`kept_on`] writes says to systemd: a stop asked for
/// by hand -- by `systemctl stop`, or any other caller of the manager's
/// `StopUnit` -- is refused, a restart asked for by hand with it, and an
/// isolation leaves the unit as it is. A stop that follows from a
/// dependency is not refused: the machine's shutdown, which every unit
/// conflicts with, and the stop of what the unit is bound to. Its
/// documentation is the drop-in itself, whose header says why and where a
/// protection is changed: `systemctl status`, which systemd's refusal
/// points at, says it as the unit's `Docs:` -- the unit's name as systemd
/// spells it (`%n`), a mount's `\x2d` among it. A machine carries no
/// manual and knows no address of one, so the header names its section.
/// Each its directive's name and its value, in `[Unit]`; the `%n` is
/// systemd's, which it reads as the unit's name.
pub(super) const KEPT_ON_LINES: [(&str, &str); 3] = [
    (
        "Documentation",
        "file:///etc/systemd/system/%n.d/10-atomos-kept-on.conf",
    ),
    ("RefuseManualStop", "yes"),
    ("IgnoreOnIsolate", "yes"),
];

/// Why [`KEPT_ON`] is there, said in its header: where a protection is
/// changed, and the manual's section that says more.
const KEPT_ON_BECAUSE: &str = "a protection of the running machine, kept on while it runs \
                               (decision 0086): a stop by hand is refused and an isolation \
                               leaves it running -- a protection is changed in the project, \
                               tested, then rolled out as a new version; the atomos Manual \
                               says why under \"A protection stays on while the machine runs\"";

/// Keep `unit` -- one of the image's, its package's or this project's --
/// on while the machine runs, as a unit that holds a protection is
/// ([`atomos_config::protection::held`]; decision 0086 as amended
/// 2026-12-24): its own drop-in, `10-atomos-kept-on.conf`, refuses a stop
/// asked for by hand and leaves it running through an isolation; nothing
/// else of the unit is touched.
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is no unit's; [`Error::Tree`],
/// naming the drop-in.
pub fn kept_on(rootfs: &mut Rootfs, unit: &str) -> Result<(), Error> {
    if !unit_name(unit) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "keeping {unit:?} on while the machine runs: not a unit's name as systemd spells \
                 one"
            ),
        });
    }
    let mut kept = Part::new("Unit");
    for (directive, value) in KEPT_ON_LINES {
        kept.directive(directive, value);
    }
    let mut drop_in = Unit::new();
    drop_in.push(kept);
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{unit}.d/{KEPT_ON}"),
            contents: text_or_refusal(&drop_in, &format!("keeping {unit} on"))?,
            because: format!("{unit} holds {KEPT_ON_BECAUSE}"),
        },
    )
}

/// The drop-in [`upheld`] writes.
pub const UPHOLDS: &str = "10-atomos-upholds.conf";

/// What [`upheld`] writes for the unit `by`: what a step that has a unit
/// upheld says it writes.
#[must_use]
pub fn upholding(by: &str) -> Place {
    Place::path(format!("{DIRECTORY}/{by}.d/{UPHOLDS}"))
}

/// The drop-in by which the unit `by` upholds `unit` (`Upholds=`): while
/// `by` is active, systemd starts `unit` whenever it finds it inactive or
/// failed, with no job queued for it -- for a device's unit, at every
/// appearance of the device, and again once a stop its going queued has
/// run, should it have come back before. Its own drop-in, [`UPHOLDS`], so
/// that nothing else of `by` is touched.
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is no unit's or a reason that is
/// not one line; [`Error::Tree`], naming the drop-in.
pub fn upheld(rootfs: &mut Rootfs, by: &str, unit: &str, because: &str) -> Result<(), Error> {
    upheld_in(rootfs, (by, UPHOLDS), unit, because)
}

/// The drop-in of the services' sockets the device of an interface
/// upholds ([`super::SocketUnit::upheld_by`]): one for each service, named
/// after it, beside another's and [`UPHOLDS`] -- `Upholds=` is a list, and
/// each drop-in adds to it.
pub(super) fn upholds_sockets_of(service: &str) -> String {
    format!("10-atomos-upholds-{service}.conf")
}

/// [`upheld`], in the drop-in `file` of `by`.
pub(super) fn upheld_in(
    rootfs: &mut Rootfs,
    (by, file): (&str, &str),
    unit: &str,
    because: &str,
) -> Result<(), Error> {
    if !unit_name(by) || !unit_name(unit) || because.contains(['\n', '\r']) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the upholding of {unit:?} by {by:?}: each a unit's name as systemd spells one, \
                 and why on one line"
            ),
        });
    }
    let mut upholds = Part::new("Unit");
    upholds.directive("Upholds", unit);
    let mut drop_in = Unit::new();
    drop_in.push(upholds);
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{by}.d/{file}"),
            contents: text_or_refusal(&drop_in, &format!("the upholding of {unit} by {by}"))?,
            because: because.to_owned(),
        },
    )
}

/// What a masked unit's link points at, as `systemctl mask` makes it.
const MASKED: &str = "/dev/null";

/// Where [`mask`] links `unit`: what a step that masks it says it writes.
#[must_use]
pub fn masking(unit: &str) -> Place {
    Place::path(format!("{DIRECTORY}/{unit}"))
}

/// Keep a unit the image has from ever starting, whoever asks for it -- a
/// dependency, a device's `SYSTEMD_WANTS`, the bus or `systemctl start`:
/// the link to `/dev/null` beside the units, as `systemctl mask` makes it,
/// which systemd reads before the package's file and loads as `masked`.
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is no unit's; [`Error::Tree`],
/// naming the unit.
pub fn mask(rootfs: &mut Rootfs, unit: &str) -> Result<(), Error> {
    if !unit_name(unit) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("masking {unit:?}: not a unit's name as systemd spells one"),
        });
    }
    super::link_unit(rootfs, &format!("{DIRECTORY}/{unit}"), MASKED)
        .map_err(super::doing(format!("masking {unit}")))
}

/// Where [`import_none`] writes for `unit`: what a step that closes it says
/// it writes.
#[must_use]
pub fn importing_none(unit: &str) -> Place {
    Place::path(format!("{DIRECTORY}/{unit}.d/{CREDENTIALS_DROP_IN}.conf"))
}

/// Have a service a package ships import none of the credentials the machine
/// was handed at boot: its `ImportCredential=` reset, every glob of the
/// package's, in a drop-in of this project's own ([`CREDENTIALS_DROP_IN`]),
/// read after the unit's file. What the service is given it is given by
/// `LoadCredential=`, from the image's own files, as any service of
/// atomos's is.
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is no service's or a reason that
/// is not one line; [`Error::Tree`], naming the drop-in.
pub fn import_none(rootfs: &mut Rootfs, unit: &str, because: &[&str]) -> Result<(), Error> {
    if let Some(problem) = unsayable_drop_in(unit, CREDENTIALS_DROP_IN, because)
        .or_else(|| (!unit.ends_with(".service")).then(|| "not a service".to_owned()))
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the credentials of {unit}: {problem}"),
        });
    }
    let mut drop_in = Unit::new();
    for line in because {
        drop_in.opening(*line);
    }
    let mut imported = Part::new("Service");
    imported.directive("ImportCredential", "");
    drop_in.push(imported);
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{unit}.d/{CREDENTIALS_DROP_IN}.conf"),
            contents: text_or_refusal(&drop_in, &format!("the credentials of {unit}"))?,
            because: format!("that {unit} imports no credential the machine was handed"),
        },
    )
}

/// Where [`for_root`] writes for `socket`: what a step that narrows it says
/// it writes.
#[must_use]
pub fn for_root_at(socket: &str) -> Place {
    Place::path(format!("{DIRECTORY}/{socket}.d/{VARLINK_DROP_IN}.conf"))
}

/// Have a socket a package ships opened by root alone: the file systemd
/// makes for each of its listeners `0600` (`SocketMode=`), in a drop-in of
/// this project's own ([`VARLINK_DROP_IN`]).
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is no socket's or a reason that
/// is not one line; [`Error::Tree`], naming the drop-in.
pub fn for_root(rootfs: &mut Rootfs, socket: &str, because: &[&str]) -> Result<(), Error> {
    if let Some(problem) = unsayable_drop_in(socket, VARLINK_DROP_IN, because)
        .or_else(|| (!socket.ends_with(".socket")).then(|| "not a socket".to_owned()))
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the mode of {socket}: {problem}"),
        });
    }
    let mut drop_in = Unit::new();
    for line in because {
        drop_in.opening(*line);
    }
    let mut mode = Part::new("Socket");
    mode.directive("SocketMode", "0600");
    drop_in.push(mode);
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{socket}.d/{VARLINK_DROP_IN}.conf"),
            contents: text_or_refusal(&drop_in, &format!("the mode of {socket}"))?,
            because: format!("that {socket} is root's alone"),
        },
    )
}

/// Whether a package's unit under `changed` waits for the vault (Q-499), by
/// the one rule of the units written here: it is given a secret of the
/// vault, or hands the keyring something to keep -- a package's unit is
/// given no credential it starts without. What it runs once reloaded and
/// what its stop runs are not asked: the vault's gate is one of its start,
/// passed or not before either can run.
fn needs_the_vault(changed: &Changed<'_>) -> bool {
    let optional: [&str; 0] = [];
    super::needs_the_vault(
        changed.credentials.iter().copied(),
        &optional,
        hands_over(changed),
    )
}

/// Whether a package's unit under `changed` hands the keyring something to
/// keep, which the device vault keeps.
fn hands_over(changed: &Changed<'_>) -> bool {
    std::iter::once(changed.start)
        .chain(changed.start_before.iter().copied())
        .chain(changed.then.iter().copied())
        .any(super::hands_over)
}

/// The lines of a package's unit under `changed` given a secret of the
/// vault, or handing it something to keep: as every unit written here, it
/// waits for the vault and does not start without it (Q-499); and what it
/// hands over, the device vault keeps, so that where that is refused it
/// does not start (D-20261225-0413-3).
fn vault_and_device_vault(part: &mut Part, changed: &Changed<'_>) {
    super::vault_opened(part);
    if hands_over(changed) {
        super::device_vault_kept(part);
    }
}

/// The `[Unit]` section of a [`Changed`], where it changes anything there:
/// what the unit is, needs and waits for.
fn unit_section(changed: &Changed<'_>) -> Option<Part> {
    let vault = needs_the_vault(changed);
    if changed.description.is_some()
        || !changed.requires.is_empty()
        || !changed.after.is_empty()
        || !changed.bound_to.is_empty()
        || !changed.wants.is_empty()
        || !changed.part_of.is_empty()
        || vault
    {
        let mut unit = Part::new("Unit");
        if let Some(description) = changed.description {
            unit.directive("Description", literal(description));
        }
        for (directive, units) in [
            ("Requires", changed.requires),
            ("BindsTo", changed.bound_to),
            ("PartOf", changed.part_of),
            ("Wants", changed.wants),
            ("After", changed.after),
        ] {
            if !units.is_empty() {
                unit.directive(directive, units.join(" "));
            }
        }
        if vault {
            vault_and_device_vault(&mut unit, changed);
        }
        Some(unit)
    } else {
        None
    }
}

/// Whether `changed` says anything of the unit's `[Service]` section: a
/// slice, a command, a stop, a credential, the environment, groups, a
/// reload or a directory of logs.
fn says_of_the_service(changed: &Changed<'_>) -> bool {
    changed.slice.is_some()
        || !changed.start.is_empty()
        || !changed.start_before.is_empty()
        || !changed.then.is_empty()
        || !changed.stop.is_empty()
        || !changed.credentials.is_empty()
        || !changed.environment.is_empty()
        || !changed.groups.is_empty()
        || !changed.reloaded.is_empty()
        || changed.reload_cleared
        || changed.logs.is_some()
}

/// Where [`stopped_with_the_machine`] writes for `unit`: what a step that
/// lays it says it writes.
#[must_use]
pub fn stopping_with_the_machine(unit: &str) -> Place {
    Place::path(format!("{DIRECTORY}/{unit}.d/{STOPPED_DROP_IN}.conf"))
}

/// Have a unit a package ships without systemd's default dependencies
/// stopped by the machine's stop as atomos's own early units are
/// ([`super::Ordering::Early`]): in conflict with `shutdown.target` and
/// ordered before it, in a drop-in of this project's own
/// ([`STOPPED_DROP_IN`]), saying [`STOPPED_SAYS`], which the claims read.
/// The stop's transaction then cancels its start where it is still to
/// come, rather than letting it start with the machine half stopped
/// (`systemd.special(7)`; docs/boot/testd.md, "Its stops").
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is no unit's or a reason that
/// is not one line; [`Error::Tree`], naming the drop-in.
pub fn stopped_with_the_machine(
    rootfs: &mut Rootfs,
    unit: &str,
    because: &[&str],
) -> Result<(), Error> {
    if let Some(problem) = unsayable_drop_in(unit, STOPPED_DROP_IN, because) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the stop of {unit}: {problem}"),
        });
    }
    let mut drop_in = Unit::new();
    for line in because {
        drop_in.opening(*line);
    }
    let mut stopped = Part::new("Unit");
    for (name, value) in STOPPED_SAYS.lines().filter_map(|line| line.split_once('=')) {
        stopped.directive(name, value);
    }
    drop_in.push(stopped);
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{unit}.d/{STOPPED_DROP_IN}.conf"),
            contents: text_or_refusal(&drop_in, &format!("the stop of {unit}"))?,
            because: format!("that the machine's stop stops {unit}"),
        },
    )
}

/// Lay a [`Changed`] over a unit the image already has, in a drop-in of this
/// project's own.
///
/// A command is replaced by resetting the package's first: an empty
/// `ExecStart=` and then this one -- an empty `ExecStop=` and then the stop's
/// -- since a drop-in's commands are otherwise added to the unit's.
///
/// # Errors
///
/// [`Error::Unsupported`] for a unit or drop-in name that is not one, a line
/// that is not one line, a program not named by its path, a word holding a
/// NUL byte, or a credential that cannot be written; [`Error::Tree`], naming
/// the drop-in.
pub fn change(rootfs: &mut Rootfs, changed: &Changed<'_>) -> Result<(), Error> {
    change_bounded(rootfs, changed, None)
}

/// [`change`], and where the unit is `placed`, the bounds of what it holds
/// while it runs and what keeps a secret it holds in its memory, last in
/// its `[Service]`, read over its package's unit ([`place`]): a unit placed
/// without bounds whose package's unit runs beyond its start is refused.
fn change_bounded(
    rootfs: &mut Rootfs,
    changed: &Changed<'_>,
    placed: Option<Placed<'_>>,
) -> Result<(), Error> {
    let bounds = placed.and_then(|placed| placed.bounds);
    let given: &[Given<'_>] = placed.map_or(&[], |placed| placed.given);
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the change of {}: {problem}", changed.unit),
    };
    if let Some(problem) = unsayable_change(changed)
        .or_else(|| bounds.and_then(unsayable_bounds))
        .or_else(|| unsayable_given(given))
    {
        return Err(refused(problem));
    }
    // The package's unit this drop-in lies over, as systemd reads the two:
    // read only where the unit is placed, as a plain change reads nothing
    // its step did not declare.
    let packaged = placed.map_or_else(String::new, |_| package_s_unit(rootfs, changed.unit));
    if let Some(problem) = placed.and_then(|placed| runs_on_unbounded(placed.bounds, &packaged)) {
        return Err(refused(problem));
    }
    let secret = holds_a_secret(given, &[]);
    let command = |argv: &[&str]| {
        command_line(
            &argv
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>(),
        )
    };

    let mut drop_in = Unit::new();
    for line in changed.because {
        drop_in.opening(*line);
    }
    if let Some(unit) = unit_section(changed) {
        drop_in.push(unit);
    }
    if says_of_the_service(changed) || bounds.is_some() || secret {
        let mut service = Part::new("Service");
        if let Some(layer) = changed.slice {
            service
                .directive("Slice", layer.slice())
                .directive("OOMScoreAdjust", layer.oom_score_adjust().to_string());
        }
        for before in changed.start_before {
            service.directive("ExecStartPre", command(before));
        }
        if !changed.start.is_empty() {
            service
                .directive("ExecStart", "")
                .directive("ExecStart", command(changed.start));
        }
        for then in changed.then {
            service.directive("ExecStartPost", command(then));
        }
        if !changed.stop.is_empty() {
            service.directive("ExecStop", "");
            for stop in changed.stop {
                service.directive("ExecStop", command(stop));
            }
        }
        for (name, source) in changed.credentials {
            service.directive("LoadCredential", format!("{name}:{}", literal(source)));
        }
        for (name, value) in changed.environment {
            service.directive("Environment", format!("{name}={value}"));
        }
        if !changed.groups.is_empty() {
            service.directive("SupplementaryGroups", changed.groups.join(" "));
        }
        if changed.reload_cleared {
            service.directive("ExecReload", "");
        }
        for reloaded in changed.reloaded {
            service.directive("ExecReload", command(reloaded));
        }
        if let Some((logs, mode)) = changed.logs {
            service
                .directive("LogsDirectory", "")
                .directive("LogsDirectory", logs)
                .directive("LogsDirectoryMode", format!("{:04o}", mode & 0o7777));
        }
        if !changed.start_before.is_empty()
            || !changed.then.is_empty()
            || !changed.stop.is_empty()
            || !changed.reloaded.is_empty()
        {
            // Each command it adds ends by itself, and systemd gives the
            // unit's every process one environment (`super::by_the_stream`).
            super::ByTheStream::ACommandBesideEnds.said(&mut service);
        }
        if let Some(bounds) = bounds {
            with_bounds(&mut service, bounds, &packaged);
        }
        with_secrets_kept(&mut service, given, &[]);
        drop_in.push(service);
    }
    let out = text_or_refusal(&drop_in, &format!("the change of {}", changed.unit))?;

    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{}.d/{}.conf", changed.unit, changed.name),
            contents: out,
            because: format!("what this image changes of {}", changed.unit),
        },
    )
}

/// What everything in a slice, a scope or a service may hold of the
/// machine's memory together, and what of it is kept for it, laid over it
/// in a drop-in of this project's own (Q-229).
///
/// Shares of the memory the machine has, as systemd reads `25%`: an image is
/// built before anybody knows the machine it will run on. What is kept for
/// one service may be a size instead: what it runs in does not grow with
/// the machine.
#[derive(Debug, Clone, Copy)]
pub struct Bounded<'a> {
    /// The slice, `user.slice`, the scope or the service -- by its name's
    /// start for every unit that starts so, `session-.scope`,
    /// `user-.slice`, or a template's for each of its instances,
    /// `getty@.service`.
    pub unit: &'a str,
    /// The drop-in, without `.conf`: `20-atomos-logins`.
    pub name: &'a str,
    /// Why, written into the drop-in, a line each.
    pub because: &'a [&'a str],
    /// The most of the machine's memory everything in it may hold, a whole
    /// percentage of it (`MemoryMax=`): what its processes have, and what
    /// they wrote to a file in memory. `None` for no bound of its own.
    pub limit: Option<u8>,
    /// The most of it that may be in swap, a whole percentage of the
    /// memory (`MemorySwapMax=`), `0` for none: swap in memory is memory
    /// too -- compressed, but no smaller when what was written does not
    /// compress -- and the kernel counts it apart from the unit's memory.
    /// `None` for no bound of its own.
    pub swap_limit: Option<u8>,
    /// What of its memory is kept for it, `None` for nothing.
    pub protection: Option<Protection>,
}

/// What of a unit's memory the kernel keeps for it when the machine is
/// short of memory: as the kernel's own documentation names the two
/// (`Documentation/admin-guide/cgroup-v2.rst`), and both only up to what the
/// unit holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    /// Not reclaimed from it while it holds no more, `MemoryMin=`
    /// (`memory.min`): what must not be taken even if nothing else is left.
    Hard(Amount),
    /// Reclaimed from it only once nothing unprotected is left elsewhere,
    /// `MemoryLow=` (`memory.low`).
    BestEffort(Amount),
}

/// How much of the memory a [`Protection`] keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Amount {
    /// A whole percentage of the machine's memory: `30%`.
    Share(u8),
    /// A size, in mebibytes: `16M`, for what does not grow with the
    /// machine.
    Mebibytes(u32),
}

impl Protection {
    /// The setting and how much it keeps.
    fn written(self) -> (&'static str, Amount) {
        match self {
            Self::Hard(amount) => ("MemoryMin", amount),
            Self::BestEffort(amount) => ("MemoryLow", amount),
        }
    }
}

impl std::fmt::Display for Amount {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Share(share) => write!(out, "{share}%"),
            Self::Mebibytes(size) => write!(out, "{size}M"),
        }
    }
}

/// Lay a [`Bounded`] over a slice, a scope or a service.
///
/// # Errors
///
/// [`Error::Unsupported`] for a unit or drop-in name that is not one, a unit
/// that is no slice, scope or service, a line that is not one line, a bound
/// that says nothing, a limit or protection that is none or more than all of
/// the memory, a swap limit of more than all of it, or a share kept above
/// the limit; [`Error::Tree`], naming the drop-in.
pub fn bound(rootfs: &mut Rootfs, bounded: &Bounded<'_>) -> Result<(), Error> {
    // The unit's kind as systemd reads it, after its last dot, which is
    // spelled one way only; its section is named for it.
    let section = match bounded.unit.rsplit_once('.').map(|(_, kind)| kind) {
        Some("slice") => Some("Slice"),
        Some("scope") => Some("Scope"),
        Some("service") => Some("Service"),
        _ => None,
    };
    let protected = bounded.protection.map(Protection::written);
    let problem = unsayable_drop_in(bounded.unit, bounded.name, bounded.because)
        .or_else(|| {
            section
                .is_none()
                .then(|| "no slice, scope or service".to_owned())
        })
        .or_else(|| unbounded(bounded, protected));
    let (Some(section), None) = (section, problem.as_ref()) else {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the bounds of {}: {}",
                bounded.unit,
                problem.unwrap_or_default()
            ),
        });
    };
    let mut drop_in = Unit::new();
    for line in bounded.because {
        drop_in.opening(*line);
    }
    let mut part = Part::new(section);
    if let Some(limit) = bounded.limit {
        part.directive("MemoryMax", format!("{limit}%"));
    }
    match bounded.swap_limit {
        Some(0) => {
            part.directive("MemorySwapMax", "0");
        }
        Some(share) => {
            part.directive("MemorySwapMax", format!("{share}%"));
        }
        None => {}
    }
    if let Some((setting, amount)) = protected {
        part.directive(setting, amount.to_string());
    }
    drop_in.push(part);
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{}.d/{}.conf", bounded.unit, bounded.name),
            contents: text_or_refusal(&drop_in, &format!("the bounds of {}", bounded.unit))?,
            because: if bounded.limit.is_none() && bounded.swap_limit.is_none() {
                format!(
                    "what of the memory is kept for everything in {}",
                    bounded.unit
                )
            } else {
                format!("what everything in {} holds of the memory", bounded.unit)
            },
        },
    )
}

/// What makes a [`Bounded`] one no drop-in can say: nothing bounded or kept,
/// a share outside what memory is, or more kept than may be held.
fn unbounded(bounded: &Bounded<'_>, protected: Option<(&str, Amount)>) -> Option<String> {
    let none_of_it = |setting: &str, share: u8| {
        (!(1..=100).contains(&share))
            .then(|| format!("{setting}={share}% is not a share of memory anything can run in"))
    };
    if bounded.limit.is_none() && bounded.swap_limit.is_none() && protected.is_none() {
        return Some("a bound that bounds nothing and keeps nothing".to_owned());
    }
    bounded
        .limit
        .and_then(|limit| none_of_it("MemoryMax", limit))
        .or_else(|| {
            bounded
                .swap_limit
                .filter(|share| *share > 100)
                .map(|share| format!("MemorySwapMax={share}% is more than all of the memory"))
        })
        .or_else(|| match protected {
            Some((setting, Amount::Share(share))) => none_of_it(setting, share),
            Some((setting, Amount::Mebibytes(0))) => Some(format!("{setting}=0M keeps nothing")),
            Some((setting, Amount::Mebibytes(size)))
                if atomos_config::layers::kept_beside(bounded.unit) =>
            {
                Some(format!(
                    "{setting}={size}M is a size kept by a top-level slice beside the base and \
                     the workload, whose bound leaves room only for a share of the memory \
                     (decision 0152 as amended 2026-12-26): atomos-init would refuse it at every \
                     start and lay neither layer's bounds"
                ))
            }
            _ => None,
        })
        .or_else(|| match (protected, bounded.limit) {
            (Some((setting, Amount::Share(kept))), Some(limit)) if kept > limit => Some(format!(
                "{setting}={kept}% keeps more than MemoryMax={limit}% lets it hold"
            )),
            _ => None,
        })
}

/// A drop-in the image carries outside the units' directories, for
/// `atomos-trial-generator` to lay over units at boot where it decides to
/// (decision 0067): what the units it is laid over do to the machine as they fail or
/// succeed, and how long the one that runs may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Carried<'a> {
    /// Where the image carries it, an absolute path outside the units'
    /// directories.
    pub path: &'a str,
    /// Why, written into it, a line each.
    pub because: &'a [&'a str],
    /// Whether the machine starts again as a unit it is laid over succeeds
    /// (`SuccessAction=reboot`).
    pub success_restarts: bool,
    /// Whether the machine starts again as one fails
    /// (`FailureAction=reboot`), in place of what the unit says.
    pub failure_restarts: bool,
    /// How long the service it is laid over may run, as systemd says a span
    /// (`RuntimeMaxSec=`).
    pub runs_at_most: Option<&'a str>,
    /// The bounds of a slice, each written with no value, which
    /// `atomos-init` fills in at every start from what the machine has
    /// (decision 0152): `MemoryMin` of the base's slice, `TasksMax` of the
    /// workload's. Laid over a slice, the drop-in says nothing else. Empty
    /// for none.
    pub bounds: &'a [&'a str],
}

/// The bounds of a slice a [`Carried`] leaves for `atomos-init` to fill
/// in, as systemd.resource-control(5) names them.
const SLICE_BOUNDS: [&str; 6] = [
    "MemoryMin",
    "MemoryLow",
    "MemoryHigh",
    "MemoryMax",
    "MemorySwapMax",
    "TasksMax",
];

/// Write a [`Carried`] drop-in.
///
/// # Errors
///
/// [`Error::Unsupported`] for a path not absolute, inside a directory
/// systemd reads units from or under `/run` -- where the image keeps
/// nothing -- or with a `..` in it; a line that is not one line; a span
/// systemd does not read as it is written; a bound that is no slice's, or
/// one beside what a service does; [`Error::Tree`], naming it.
pub fn carried(rootfs: &mut Rootfs, carried: &Carried<'_>) -> Result<(), Error> {
    if !carried.path.starts_with('/')
        || atomos_objects::in_systemd_s_directories(carried.path)
        || carried.path.starts_with("/run/")
        || carried.path.split('/').any(|part| part == "..")
        || carried
            .because
            .iter()
            .chain(carried.runs_at_most.iter())
            .chain([&carried.path])
            .any(|line| line.chars().any(char::is_control) || line.ends_with('\\'))
        || carried
            .runs_at_most
            .is_some_and(|span| !super::sayable::is_span(span))
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the drop-in carried at {:?}: an absolute path outside the units' directories, \
                 and lines that are one line each",
                carried.path
            ),
        });
    }
    if carried
        .bounds
        .iter()
        .any(|setting| !SLICE_BOUNDS.contains(setting))
        || (!carried.bounds.is_empty()
            && (carried.success_restarts
                || carried.failure_restarts
                || carried.runs_at_most.is_some()))
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the drop-in carried at {:?}: bounds of a slice, {}, and nothing a service \
                 does beside them",
                carried.path,
                SLICE_BOUNDS.join(", ")
            ),
        });
    }
    let mut drop_in = Unit::new();
    for line in carried.because {
        drop_in.opening(*line);
    }
    let what = format!("the drop-in carried at {}", carried.path);
    if !carried.bounds.is_empty() {
        let mut bounds = Part::new("Slice");
        for setting in carried.bounds {
            bounds.directive(*setting, "");
        }
        drop_in.push(bounds);
        // Kept outside systemd's directories, as every carried drop-in is.
        return crate::systemfile::install(
            rootfs,
            &SystemFile {
                path: carried.path.to_owned(),
                contents: text_or_refusal(&drop_in, &what)?,
                because: format!("a slice's bounds atomos-init fills in, {}", carried.path),
            },
        );
    }
    let mut actions = Part::new("Unit");
    if carried.success_restarts {
        actions.directive("SuccessAction", "reboot");
    }
    if carried.failure_restarts {
        actions.directive("FailureAction", "reboot");
    }
    drop_in.push(actions);
    if let Some(span) = carried.runs_at_most {
        let mut runs = Part::new("Service");
        runs.directive("RuntimeMaxSec", span);
        drop_in.push(runs);
    }
    // Kept outside systemd's directories, where the generator reads it:
    // a system file, written as one.
    crate::systemfile::install(
        rootfs,
        &SystemFile {
            path: carried.path.to_owned(),
            contents: text_or_refusal(&drop_in, &what)?,
            because: format!(
                "a drop-in atomos-trial-generator lays over units, {}",
                carried.path
            ),
        },
    )
}

#[cfg(test)]
mod tests {
    //! What a check of the boot's assessment does as it fails for good, and
    //! the drop-in the image carries for `atomos-trial-generator`: held to
    //! systemd.unit(5) and to decisions 0067 and 0078.

    use atomos_modulekit::limit::Limit;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::step::Step;

    use super::{
        BOOT_CHECK, BootCheck, Bounds, Carried, Failed, Given, PLACED, Prerequisite,
        STOPPED_DROP_IN, boot_check, carried, place, stopped_with_the_machine,
        stopping_with_the_machine,
    };

    /// The text of `path` in `rootfs`, past the two lines that say who wrote
    /// it.
    fn body(rootfs: &Rootfs, path: &str) -> String {
        let text = String::from_utf8(rootfs.read(path).expect("written").to_vec()).expect("text");
        text.splitn(3, '\n').nth(2).expect("a body").to_owned()
    }

    /// A machine of the recommended configuration, published or not.
    fn machine(published: bool) -> atomos_config::schema::Config {
        let mut config = atomos_config::recommended::on("domain: home.arpa\n", "target: vm\n")
            .expect("it reads");
        config.published = published.then(|| atomos_config::schema::update::Published {
            project: "office".to_owned(),
            at: atomos_config::error::Location { line: 1, column: 1 },
            administrators: Vec::new(),
            brake: atomos_brake::limits::Limits::default(),
            entries: atomos_brake::kept::Kept::default(),
        });
        config
    }

    /// Requirement: a package's unit without systemd's default dependencies
    /// is stopped by the machine's stop as atomos's own early units are, so
    /// that a start still queued as the stop begins is cancelled
    /// (shutdownjudged, 2026-12-29: three such starts made in a reboot of a
    /// first start). Technique: equivalence classes of the unit and its
    /// reason (a socket's and a service's name; a name that is no unit's, a
    /// reason of two lines). Oracle: systemd.special(7), `shutdown.target`:
    /// `Conflicts=` and `Before=` it, as the default dependencies say them.
    #[test]
    fn a_package_s_early_unit_is_stopped_with_the_machine_by_a_drop_in_of_its_own() {
        let mut rootfs = Rootfs::new();
        for unit in ["systemd-sysext.socket", "console-setup.service"] {
            stopped_with_the_machine(&mut rootfs, unit, &["why, one line"]).expect("laid");
            let path = format!("/etc/systemd/system/{unit}.d/{STOPPED_DROP_IN}.conf");
            assert_eq!(stopping_with_the_machine(unit).to_string(), path);
            assert_eq!(
                body(&rootfs, &path),
                "# why, one line\n[Unit]\nConflicts=shutdown.target\nBefore=shutdown.target\n"
            );
        }
        assert!(stopped_with_the_machine(&mut rootfs, "no unit", &[]).is_err());
        assert!(stopped_with_the_machine(&mut rootfs, "a.socket", &["two\nlines"]).is_err());
    }

    /// A tree with `unit`'s file as its package lays it, of `text`.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn packaged(unit: &str, text: &str) -> Rootfs {
        let mut rootfs = Rootfs::new();
        rootfs
            .undergo(
                &[],
                vec![(
                    format!("usr/lib/systemd/system/{unit}"),
                    atomos_modulekit::rootfs::Entry::file(text, 0o644),
                )],
            )
            .expect("laid as a package lays it");
        rootfs
    }

    /// A step that makes a check.
    fn step() -> Step {
        Step::new(crate::ssh::ID, "make a check", Limit::minutes(1))
    }

    /// Requirement: decision 0078 -- a check that fails for good on a
    /// machine an administrator signs versions for falls back at once; on
    /// any other it is said and nothing more. Technique: equivalence
    /// partitioning over the two machines, each word carried and read back
    /// (a round trip). Oracle: the decision's two cases, and systemd.unit(5)
    /// -- `OnFailure=` starts its units as the unit enters the failed state.
    #[test]
    fn a_failed_check_falls_back_only_where_versions_are_signed_and_the_step_says_which() {
        for (published, failed, word) in [
            (false, Failed::Said, "is said"),
            (true, Failed::FallsBack, "falls back"),
        ] {
            let config = machine(published);
            assert_eq!(Failed::of(&config), failed);
            let carried = Failed::carried(step(), &config);
            assert_eq!(
                carried
                    .inputs
                    .get("a check that fails for good")
                    .map(String::as_str),
                Some(word)
            );
            assert_eq!(Failed::declared(&carried).expect("declared"), failed);
        }
        for (failed, fallback) in [
            (
                Failed::FallsBack,
                "OnFailure=atomos-update-fallback.service\n",
            ),
            (Failed::Said, ""),
        ] {
            let mut rootfs = Rootfs::new();
            boot_check(&mut rootfs, super::ID, &NFTABLES, failed).expect("made a check");
            assert_eq!(
                body(
                    &rootfs,
                    &format!("/etc/systemd/system/nftables.service.d/{BOOT_CHECK}"),
                ),
                format!("[Unit]\nBefore=boot-complete.target\n{fallback}")
            );
        }
    }

    /// A check of a package's unit that needs nothing its unit does not
    /// order it after.
    const NFTABLES: BootCheck<'static> = BootCheck {
        unit: "nftables.service",
        prerequisites: &[],
        passed: None,
    };

    /// Requirement: roadmap M9.101 -- a check whose pass is a file of its
    /// own has `boot-complete.target` assert it, by a drop-in of the
    /// target's named for the check, which the step names among what it
    /// writes; a check without one asserts nothing; a pass that is no
    /// absolute path a unit says is refused. Technique: equivalence
    /// partitioning over the pass (none, a path, a relative path, a path
    /// with a space, one with a specifier's `%`, a line's end). Oracle: systemd.unit(5)
    /// (`AssertPathExists=`, a drop-in directory `<unit>.d/`).
    #[test]
    fn a_check_whose_pass_is_its_own_file_has_the_target_assert_it() {
        let asserting = "/etc/systemd/system/boot-complete.target.d/atomos-own.service.conf";
        let passing = BootCheck {
            unit: "atomos-own.service",
            prerequisites: &[],
            passed: Some("/run/atomos-own/passed"),
        };
        let mut rootfs = Rootfs::new();
        boot_check(&mut rootfs, super::ID, &passing, Failed::FallsBack).expect("made a check");
        assert_eq!(
            body(&rootfs, asserting),
            "[Unit]\nAssertPathExists=/run/atomos-own/passed\n"
        );
        assert!(
            super::made_a_boot_check(&passing)
                .contains(&atomos_modulekit::effects::Place::path(asserting)),
            "the step says it writes it"
        );
        let mut rootfs = Rootfs::new();
        boot_check(&mut rootfs, super::ID, &NFTABLES, Failed::FallsBack).expect("made a check");
        assert!(rootfs.entry(asserting).is_none());
        assert!(
            !super::made_a_boot_check(&NFTABLES)
                .iter()
                .any(|place| format!("{place:?}").contains("boot-complete.target.d")),
            "nothing asserted, nothing said"
        );
        for unsaid in [
            "run/passed",
            "/run/a passed",
            "/run/%n.passed",
            "/run/passed\nAssertPathExists=/",
        ] {
            let check = BootCheck {
                passed: Some(unsaid),
                ..passing
            };
            let mut rootfs = Rootfs::new();
            assert!(
                boot_check(&mut rootfs, super::ID, &check, Failed::FallsBack).is_err(),
                "{unsaid:?}"
            );
        }
    }

    /// The places a test's check is required from and dropped into.
    fn places(unit: &str) -> (String, String) {
        (
            format!("/etc/systemd/system/boot-complete.target.requires/{unit}"),
            format!("/etc/systemd/system/{unit}.d/{BOOT_CHECK}"),
        )
    }

    /// What a link in `rootfs` points at.
    fn link(rootfs: &Rootfs, path: &str) -> Option<atomos_modulekit::rootfs::Content> {
        rootfs.entry(path).map(|entry| entry.content.clone())
    }

    /// Requirement: Q-383 and the owner's rule of 2026-12-23 (no
    /// makeshift) -- a check is ordered on what it reads and judged on its
    /// first start: a check that reads the TPM waits for the TPM's target
    /// and device; no check is restarted, whatever its unit says; a unit of
    /// this project's own is required by a relative link, a package's by
    /// its absolute path, and [`super::made_a_boot_check`] names both
    /// places and the preset's line that enables it. Technique: equivalence partitioning over the prerequisites
    /// (none, the TPM) and the places a unit is (own, packaged), the whole
    /// drop-in compared. Oracle: systemd.unit(5) (`.requires/`, `Wants=`,
    /// `After=`, `OnFailure=`) and systemd.service(5) (`RestartMode=`,
    /// whose default `normal` passes a failure through the failed state).
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn a_check_is_ordered_on_what_it_reads_and_judged_on_its_first_start() {
        let mut rootfs = Rootfs::new();
        rootfs
            .undergo(
                &[],
                vec![(
                    "etc/systemd/system/atomos-own.service".to_owned(),
                    atomos_modulekit::rootfs::Entry::file(
                        "[Service]\nType=oneshot\nRestart=on-failure\n",
                        0o644,
                    ),
                )],
            )
            .expect("laid as a package lays it");
        let own = BootCheck {
            unit: "atomos-own.service",
            prerequisites: &[Prerequisite::Tpm],
            passed: None,
        };
        boot_check(&mut rootfs, super::ID, &own, Failed::FallsBack).expect("made a check");
        let (required, dropped) = places("atomos-own.service");
        assert_eq!(
            body(&rootfs, &dropped),
            "[Unit]\nBefore=boot-complete.target\nOnFailure=atomos-update-fallback.service\n\
             Wants=tpm2.target dev-tpmrm0.device\nAfter=tpm2.target dev-tpmrm0.device\n"
        );
        assert_eq!(
            link(&rootfs, &required),
            Some(atomos_modulekit::rootfs::Content::Symlink(
                "../atomos-own.service".to_owned()
            ))
        );
        assert_eq!(
            super::made_a_boot_check(&own),
            [
                atomos_modulekit::effects::Place::path(required),
                atomos_modulekit::effects::Place::path(dropped),
                atomos_modulekit::effects::Place::path(crate::systemd::presets::PRESET),
            ]
        );
        // A package's unit, by its absolute path.
        boot_check(&mut rootfs, super::ID, &NFTABLES, Failed::Said).expect("made a check");
        assert_eq!(
            link(&rootfs, &places("nftables.service").0),
            Some(atomos_modulekit::rootfs::Content::Symlink(
                "/usr/lib/systemd/system/nftables.service".to_owned()
            ))
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: Q-383 and the owner's rule of 2026-12-23 -- every
        /// check's drop-in is exactly its order before the target, its
        /// fallback where it falls back, and its declared prerequisites,
        /// whatever its unit says of restarting: the drop-in adds no
        /// `Restart=`, `RestartMode=` or start limit, and leaves the unit's
        /// own lines as they are -- whether a unit's own mode lets its first
        /// failure stand is the claim `updates:checks_fall_back`'s to judge
        /// on the image. Technique:
        /// property-based, over generated units -- names, the place each is
        /// in, the `Restart=` and `RestartMode=` lines its own file holds or
        /// none -- prerequisites and both failures. Oracle: the drop-in
        /// written out independently from systemd.unit(5), and the text of
        /// the unit file left as it was.
        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "a test lays a unit's own file as the package manager does, systemd's directories open to it (ci/owners.tsv)"
        )]
        fn every_check_s_drop_in_is_its_order_its_fallback_and_its_prerequisites(
            name in "[a-z][a-z0-9-]{0,24}",
            restart in proptest::option::of(proptest::sample::select(vec![
                "Restart=no\n",
                "Restart=on-failure\n",
                "Restart=always\nRestartSec=5s\n",
                "Restart=on-abnormal\nRestartMode=direct\n",
                "Restart=on-failure\nStartLimitBurst=3\n",
            ])),
            reads_the_tpm in proptest::bool::ANY,
            falls_back in proptest::bool::ANY,
        ) {
            let unit = format!("{name}.service");
            let mut rootfs = Rootfs::new();
            let own = restart
                .map(|restart| format!("[Unit]\nDescription=x\n\n[Service]\n{restart}"));
            if let Some(text) = &own {
                rootfs
                    .undergo(
                        &[],
                        vec![(
                            format!("etc/systemd/system/{unit}"),
                            atomos_modulekit::rootfs::Entry::file(text.as_bytes(), 0o644),
                        )],
                    )
                    .expect("laid as a package lays it");
            }
            let check = BootCheck {
                unit: &unit,
                prerequisites: if reads_the_tpm { &[Prerequisite::Tpm] } else { &[] },
                passed: None,
            };
            let failed = if falls_back { Failed::FallsBack } else { Failed::Said };
            boot_check(&mut rootfs, super::ID, &check, failed).expect("made a check");
            let (required, dropped) = places(&unit);
            let expected = format!(
                "[Unit]\nBefore=boot-complete.target\n{}{}",
                if falls_back { "OnFailure=atomos-update-fallback.service\n" } else { "" },
                if reads_the_tpm {
                    "Wants=tpm2.target dev-tpmrm0.device\nAfter=tpm2.target dev-tpmrm0.device\n"
                } else {
                    ""
                },
            );
            proptest::prop_assert_eq!(body(&rootfs, &dropped), expected);
            let pointed = if own.is_some() {
                format!("../{unit}")
            } else {
                format!("/usr/lib/systemd/system/{unit}")
            };
            proptest::prop_assert_eq!(
                link(&rootfs, &required),
                Some(atomos_modulekit::rootfs::Content::Symlink(pointed))
            );
            // The unit's own file, where it has one, as it was.
            if let Some(text) = own {
                proptest::prop_assert_eq!(
                    rootfs.read(&format!("/etc/systemd/system/{unit}")),
                    Some(text.as_bytes())
                );
            }
        }
    }

    /// Requirement: a step kept from an earlier build is kept with what it
    /// did, and one that says nothing the planner wrote is no check at all.
    /// Technique: error guessing -- no word, and a word of another
    /// vocabulary. Oracle: the two words the planner writes.
    #[test]
    fn a_step_that_carries_no_word_or_another_is_refused() {
        for (carried, named) in [
            (step(), "carries None"),
            (
                step().with("a check that fails for good", "halts"),
                "carries Some(\"halts\")",
            ),
        ] {
            let said = Failed::declared(&carried).expect_err("refused").to_string();
            assert!(said.contains(named), "{said}");
        }
    }

    /// Requirement: decision 0067 -- what the units `atomos-trial-generator`
    /// lays it over do to the machine as they succeed or fail, and how long the one
    /// that runs may. Technique: equivalence partitioning over each flag,
    /// both set and none, the whole text compared. Oracle: systemd.unit(5)'s
    /// `SuccessAction=` and `FailureAction=` under `[Unit]`, and
    /// systemd.service(5)'s `RuntimeMaxSec=` under `[Service]`; a line
    /// starting with `#` a comment.
    #[test]
    fn a_carried_drop_in_says_each_action_and_the_limit_where_systemd_reads_them() {
        let path = "/usr/lib/atomos/drop-ins/trial.conf";
        let mut rootfs = Rootfs::new();
        carried(
            &mut rootfs,
            &Carried {
                path,
                because: &["Why it is laid over.", ""],
                success_restarts: true,
                failure_restarts: true,
                runs_at_most: Some("15min"),
                bounds: &[],
            },
        )
        .expect("written");
        let text = String::from_utf8(rootfs.read(path).expect("written").to_vec()).expect("text");
        assert!(
            text.starts_with(
                "# Written by atomos: a drop-in atomos-trial-generator lays over \
                 units, /usr/lib/atomos/drop-ins/trial.conf.\n"
            ),
            "{text}"
        );
        assert_eq!(
            body(&rootfs, path),
            "# Why it is laid over.\n#\n[Unit]\nSuccessAction=reboot\nFailureAction=reboot\n\n\
             [Service]\nRuntimeMaxSec=15min\n"
        );
        let mut rootfs = Rootfs::new();
        carried(
            &mut rootfs,
            &Carried {
                path,
                because: &[],
                success_restarts: false,
                failure_restarts: false,
                runs_at_most: None,
                bounds: &[],
            },
        )
        .expect("written");
        assert_eq!(body(&rootfs, path), "[Unit]\n");
    }

    /// Requirement: decision 0152 §5 -- the bounds of a slice's memory and
    /// tasks are the machine's, so the image carries each setting with its
    /// value left out, under the slice's section, for `atomos-init` to fill
    /// in. Technique: one case of three settings, the whole text compared.
    /// Oracle: systemd.resource-control(5), `[Slice]`, its `Memory*=` and
    /// `TasksMax=`.
    #[test]
    fn a_carried_drop_in_of_a_slice_s_bounds_leaves_each_number_out() {
        let path = "/usr/lib/atomos/layers/workload.conf";
        let mut rootfs = Rootfs::new();
        carried(
            &mut rootfs,
            &Carried {
                path,
                because: &["Its bounds."],
                success_restarts: false,
                failure_restarts: false,
                runs_at_most: None,
                bounds: &["MemoryHigh", "MemoryMax", "TasksMax"],
            },
        )
        .expect("written");
        assert_eq!(
            body(&rootfs, path),
            "# Its bounds.\n[Slice]\nMemoryHigh=\nMemoryMax=\nTasksMax=\n"
        );
    }

    /// Requirement: decision 0067 -- the drop-in is carried, never laid
    /// over a unit by the build, and each line is one line. Technique:
    /// equivalence partitioning of the path -- relative, under the units'
    /// directories of the system's and of a person's manager, under `/run`,
    /// climbing out by `..`, holding a control character -- of a line: a
    /// control character, a trailing backslash, in a reason and in the
    /// limit -- and of the limit: no span, a span of nought. Oracle:
    /// systemd.unit(5) -- its unit search path, and a line ending in `\`
    /// continues on the next -- and systemd.time(7) for a span.
    #[test]
    fn a_carried_drop_in_inside_the_units_directories_or_of_broken_lines_is_refused() {
        let base = Carried {
            path: "/usr/lib/atomos/drop-ins/trial.conf",
            because: &[],
            success_restarts: true,
            failure_restarts: false,
            runs_at_most: None,
            bounds: &[],
        };
        for refused in [
            Carried {
                path: "usr/lib/atomos/trial.conf",
                ..base
            },
            Carried {
                path: "/etc/systemd/system/x.service.d/trial.conf",
                ..base
            },
            Carried {
                path: "/usr/lib/systemd/system/x.service.d/trial.conf",
                ..base
            },
            Carried {
                because: &["a\nb"],
                ..base
            },
            Carried {
                because: &["continued \\"],
                ..base
            },
            Carried {
                runs_at_most: Some("15min\n"),
                ..base
            },
            Carried {
                runs_at_most: Some("15min\\"),
                ..base
            },
            Carried {
                path: "/lib/systemd/system/x.service.d/trial.conf",
                ..base
            },
            Carried {
                path: "/etc/systemd/user/x.service.d/trial.conf",
                ..base
            },
            Carried {
                path: "/run/atomos/trial.conf",
                ..base
            },
            Carried {
                path: "/usr/lib/atomos/../../../etc/systemd/system/x.conf",
                ..base
            },
            Carried {
                path: "/usr/lib/atomos/trial\n.conf",
                ..base
            },
            Carried {
                runs_at_most: Some("a while"),
                ..base
            },
            Carried {
                runs_at_most: Some("0min"),
                ..base
            },
            // A slice's bounds: a setting that is none of them, and one
            // beside what a service does.
            Carried {
                success_restarts: false,
                bounds: &["CPUWeight"],
                ..base
            },
            Carried {
                bounds: &["MemoryMin"],
                ..base
            },
        ] {
            let mut rootfs = Rootfs::new();
            let said = carried(&mut rootfs, &refused)
                .expect_err("refused")
                .to_string();
            assert!(
                said.contains(&format!("the drop-in carried at {:?}", refused.path)),
                "{said}"
            );
            assert!(rootfs.changes().is_empty(), "{said}");
        }
    }

    /// Requirement: decision 0152 §2 and §5 as amended 2026-12-27 -- a
    /// package's service run as shipped is placed in its layer's slice, at
    /// its layer's weight to the kernel's killer, by a drop-in that says
    /// that alone, and nothing that is no service's name is placed. Technique:
    /// equivalence partitioning -- a service, a unit of another kind, a
    /// name no unit has. Oracle: systemd.resource-control(5), `Slice=` under
    /// `[Service]`, and systemd.unit(5)'s drop-in directories.
    #[test]
    fn a_package_s_service_is_placed_in_its_layer_s_slice_and_nothing_else_is() {
        use atomos_config::layers::Layer;
        let mut rootfs = packaged("nftables.service", ONESHOT);
        place(&mut rootfs, "nftables.service", Layer::Network, None, &[]).expect("placed");
        let drop_in = body(
            &rootfs,
            &format!("/etc/systemd/system/nftables.service.d/{PLACED}.conf"),
        );
        let directives: Vec<&str> = drop_in
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        assert_eq!(
            directives,
            [
                "[Service]",
                "Slice=base-network.slice",
                "OOMScoreAdjust=-999"
            ],
            "{drop_in}"
        );
        for unit in ["nftables.timer", "nft tables.service", "../x.service"] {
            let mut rootfs = Rootfs::new();
            let said = place(&mut rootfs, unit, Layer::Agent, None, &[])
                .expect_err("refused")
                .to_string();
            assert!(said.contains(&format!("the change of {unit}")), "{said}");
            assert!(rootfs.changes().is_empty(), "{said}");
        }
    }

    /// A package's unit that ends once it has started.
    const ONESHOT: &str = "[Service]\nType=oneshot\nExecStart=/usr/sbin/nft\n";

    /// Requirement: decision 0411 item 8 and the unitbounds review's fourth
    /// finding -- a package's service placed without bounds is refused,
    /// naming it and why, with nothing written, unless its package's unit
    /// ends once it has started (`Type=oneshot`); a unit the image does not
    /// have says no such thing. One that runs on is placed with its bounds.
    /// Technique: equivalence partitioning over the package's unit -- none
    /// in the image, no `Type=`, `simple`, `notify`, `dbus`, `oneshot` --
    /// each without bounds and with them. Oracle: systemd.service(5),
    /// `Type=`, whose default is `simple` and of whose types `oneshot` alone
    /// is done once it has started.
    #[test]
    fn a_service_placed_without_bounds_is_refused_unless_its_unit_ends_once_started() {
        use atomos_config::layers::Layer;
        let unit = |service: Option<&str>| {
            service.map_or_else(Rootfs::new, |service| {
                packaged(
                    "quiet.service",
                    &format!("[Service]\nExecStart=/usr/bin/quiet\n{service}"),
                )
            })
        };
        let bounds = Bounds {
            tasks: 4,
            throttle: 8 << 20,
            because: &["It answers nobody, one thread, and holds little."],
        };
        let at = format!("/etc/systemd/system/quiet.service.d/{PLACED}.conf");
        for (service, why) in [
            (None, "the image has no unit of its package's"),
            (Some(""), "(Type=simple)"),
            (Some("Type=simple\n"), "(Type=simple)"),
            (Some("Type=notify\n"), "(Type=notify)"),
            (Some("Type=dbus\nBusName=quiet\n"), "(Type=dbus)"),
        ] {
            let mut rootfs = unit(service);
            let said = place(&mut rootfs, "quiet.service", Layer::Agent, None, &[])
                .expect_err(why)
                .to_string();
            assert!(
                said.contains("the change of quiet.service: it is given no bounds"),
                "{said}"
            );
            assert!(said.contains(why), "{why}: {said}");
            assert!(rootfs.read(&at).is_none(), "{said}");
            let mut rootfs = unit(service);
            place(
                &mut rootfs,
                "quiet.service",
                Layer::Agent,
                Some(&bounds),
                &[],
            )
            .expect("bounded");
            assert!(body(&rootfs, &at).contains("\nTasksMax=4\n"));
        }
        let mut rootfs = unit(Some("Type=oneshot\n"));
        place(&mut rootfs, "quiet.service", Layer::Agent, None, &[]).expect("a oneshot");
        assert!(!body(&rootfs, &at).contains("TasksMax"));
    }

    /// Requirement: decision 0411 item 8 and the coordinator's ruling on the
    /// unitbounds review's seventh finding -- a package's service placed
    /// that holds a secret, by the rules a program of atomos's own is
    /// decided by, lets none of its memory go, in the drop-in that places
    /// it, after its bounds and why; one given nothing that holds one says
    /// none of it. Technique: equivalence partitioning over what it is
    /// given -- nothing, a path that holds no secret, a key file, a secret
    /// handed to it --, the end of the drop-in compared whole. Oracle:
    /// `ProgramManifest::holds_a_secret`'s rule of a path
    /// (`atomos_program_manifest::reaches_a_secret`);
    /// systemd.resource-control(5) and systemd.exec(5).
    #[test]
    fn a_placed_service_that_holds_a_secret_lets_none_of_its_memory_go() {
        use atomos_config::layers::Layer;
        let placed = |given: &[Given<'_>]| {
            let mut rootfs = packaged("nftables.service", ONESHOT);
            place(&mut rootfs, "nftables.service", Layer::Network, None, given).expect("placed");
            body(
                &rootfs,
                &format!("/etc/systemd/system/nftables.service.d/{PLACED}.conf"),
            )
        };
        for given in [&[][..], &[Given::Path("/etc/nftables.conf")][..]] {
            let drop_in = placed(given);
            for line in ["MemorySwapMax", "MemoryZSwapMax", "LimitCORE", "secret"] {
                assert!(!drop_in.contains(line), "{given:?}: {drop_in}");
            }
        }
        let drop_in = placed(&[Given::Handed("the keys of every connection's session")]);
        assert!(
            drop_in.ends_with(
                "OOMScoreAdjust=-999\n\
                 # It holds the keys of every connection's session.\n\
                 # Its memory holds a secret: none of it swapped, none of it dumped (decision \
                 0411 item 8).\n\
                 MemorySwapMax=0\nMemoryZSwapMax=0\nLimitCORE=0\n"
            ),
            "{drop_in}"
        );
        let drop_in = placed(&[Given::Path("/etc/nftables/peer.key")]);
        assert!(
            drop_in.contains(
                "\n# It reaches /etc/nftables/peer.key, a key file or a socket of the keyring's.\n"
            ),
            "{drop_in}"
        );
        assert!(
            drop_in.ends_with("MemorySwapMax=0\nMemoryZSwapMax=0\nLimitCORE=0\n"),
            "{drop_in}"
        );
    }

    /// Requirement: decision 0411 item 8 -- a package's service placed
    /// that runs beyond its start is bounded in the same drop-in: why,
    /// then its tasks, or what its start holds where that is more, as the
    /// package's unit says its start, and its memory throttled above its
    /// need, never ended for it; bounds that say nothing, or say it in no
    /// line or no size systemd reads, are refused with nothing written.
    /// Technique: equivalence partitioning -- a start that holds fewer
    /// tasks than the bound and one that holds more, and each kind of
    /// refused bound. Oracle: systemd.resource-control(5), `TasksMax=` and
    /// `MemoryHigh=`; `atomos_config::layers::start_tasks`.
    #[test]
    fn a_package_s_service_that_runs_on_is_bounded_where_it_is_placed() {
        use atomos_config::layers::Layer;
        let bounds = |tasks: u32| Bounds {
            tasks,
            throttle: 160 << 20,
            because: &["Its listener, and two processes of each login to come."],
        };
        let placed = |rootfs: &Rootfs| {
            body(
                rootfs,
                &format!("/etc/systemd/system/sshd.service.d/{PLACED}.conf"),
            )
        };
        let mut rootfs = packaged(
            "sshd.service",
            "[Service]\nExecStart=/usr/sbin/sshd -D\nRuntimeDirectory=sshd\n",
        );
        place(
            &mut rootfs,
            "sshd.service",
            Layer::Agent,
            Some(&bounds(243)),
            &[],
        )
        .expect("placed");
        let drop_in = placed(&rootfs);
        assert!(
            drop_in.ends_with(
                "[Service]\nSlice=base-agent.slice\nOOMScoreAdjust=-999\n\
                 # Its listener, and two processes of each login to come.\n\
                 # Its memory throttled above its need, never ended for it (decision 0411 item 8).\n\
                 TasksMax=243\nMemoryHigh=160M\n"
            ),
            "{drop_in}"
        );
        assert!(!drop_in.contains("MemoryMax"), "{drop_in}");
        // Its start holds the executor and its helper for the runtime
        // directory the package's unit names: two, above a bound of one.
        place(
            &mut rootfs,
            "sshd.service",
            Layer::Agent,
            Some(&bounds(1)),
            &[],
        )
        .expect("placed");
        assert!(
            placed(&rootfs).contains("\nTasksMax=2\n"),
            "{}",
            placed(&rootfs)
        );

        for (refused, named) in [
            (
                Bounds {
                    because: &[],
                    ..bounds(8)
                },
                "bounds without why",
            ),
            (
                Bounds {
                    because: &["two\nlines"],
                    ..bounds(8)
                },
                "is not one line",
            ),
            (bounds(0), "TasksMax=0 is no bound"),
            (
                Bounds {
                    throttle: 0,
                    ..bounds(8)
                },
                "a throttle of 0 bytes",
            ),
            (
                Bounds {
                    throttle: (1 << 20) + 1,
                    ..bounds(8)
                },
                "a throttle of 1048577 bytes is no whole number of mebibytes",
            ),
        ] {
            let mut rootfs = Rootfs::new();
            let said = place(
                &mut rootfs,
                "sshd.service",
                Layer::Agent,
                Some(&refused),
                &[],
            )
            .expect_err(named)
            .to_string();
            assert!(said.contains(named), "{named}: {said}");
            assert!(rootfs.changes().is_empty(), "{said}");
        }
    }
}
