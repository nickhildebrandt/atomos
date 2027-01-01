// SPDX-License-Identifier: Apache-2.0

//! A daemon a package ships, described as every program of atomos's is: by
//! its manifest (decision 0323; decision 0411, rule 1), whose walls the one
//! compiler of every unit's walls ([`ProgramManifest::walls`]) writes into a
//! drop-in over the package's unit. The package's unit stays as it was
//! shipped and says how its program starts, runs and is told to stop (§12a)
//! -- but the signal a stop sends where the drop-in runs it as the first
//! process of a PID namespace of its own (`KillSignal=SIGKILL`, as for every
//! unit, §12b); the drop-in says everything the daemon may -- who it runs as,
//! what of the machine it sees, writes and reaches, its devices, capabilities
//! and system calls, and how much of the machine it may use -- each fact
//! once, as the unit of a program of atomos's own says it, and its exposure
//! ceiling derived from the package's unit and the drop-in together.
//!
//! Every list systemd merges that grants something is emptied before the
//! drop-in says it ([`GRANTS`]), and emptied where the drop-in grants none of
//! it: what the package's unit grants beside the manifest does not survive
//! under the drop-in.

use atomos_config::expectations::HARDENING_DROP_IN;
use atomos_config::layers::Layer;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;
use atomos_program_manifest::{Limits, ProgramManifest, User};
use atomos_unit_file::UnitFile;
use atomos_unit_file::written::{Line, Part, Unit};

use super::drop_ins::{last, with_ceiling};
use super::sayable::unsayable_described;
use super::{DIRECTORY, ID, PACKAGED, Service, text_or_refusal};
use crate::systemfile::SystemFile;

/// A daemon a package ships, and what it may do, as its manifest says it.
#[derive(Debug, Clone)]
pub struct Packaged {
    /// The layer it stands in, and so the slice it runs in (decision 0152):
    /// said for every daemon, as nothing a package ships knows atomos's
    /// layers.
    pub layer: Layer,
    /// Why it runs, and why each grant of its manifest's: a line each, in
    /// the drop-in.
    pub because: &'static [&'static str],
    /// The program, as its manifest describes it: its name its package's
    /// unit's without `.service`, and who it runs as -- the account its
    /// package makes, or root for one of the closed list's cases of a
    /// package's daemon (§12b, `Root::packaged`). Its kind is the `Type=`
    /// its package's unit says, held to it; every field that says how its
    /// program starts, runs and is told to stop stays at the closed end
    /// ([`ProgramManifest::new`]): its package's unit says it.
    pub program: ProgramManifest,
}

impl Packaged {
    /// Its unit, as its package names it: `zfs-zed.service`.
    #[must_use]
    pub fn unit(&self) -> String {
        format!("{}.service", self.program.name)
    }
}

/// The lists systemd merges from a unit and its drop-ins, each of which
/// grants: a capability, a socket's family, a system call, a device, a path
/// to write, to see or to run from, a group, an address, a port to bind, a
/// directory made and handed to the daemon. A drop-in's list is added to its
/// package's unit's, so each is emptied before the drop-in's first line of
/// it, or at the drop-in's end where the manifest grants none of it. Each
/// list is named by the directives that say it: `BindPaths=` and
/// `BindReadOnlyPaths=` add to one list of bind mounts, which an empty
/// assignment of either empties whole -- so the list is emptied once, before
/// the first line of either, and never after one (a `BindPaths=` emptied at
/// the end took a `BindReadOnlyPaths=` before it with it: sshd-keygen's keep
/// socket, absent from its `/run`, QEMU 2026-12-30). What a package's unit
/// says beyond these -- credentials, a delegated cgroup, a namespace joined
/// -- no daemon that stays is shipped with, and is not taken back here. A
/// list that restricts and that no manifest says --
/// `RestrictNetworkInterfaces=`, `RestrictFileSystems=` -- is never emptied:
/// emptied, it would restrict nothing, and a package's unit's narrowing of
/// its daemon would be lifted by the drop-in that is to narrow it.
pub(super) const GRANTS: [&[&str]; 17] = [
    &["SystemCallArchitectures"],
    &["SystemCallFilter"],
    &["RestrictAddressFamilies"],
    &["CapabilityBoundingSet"],
    &["AmbientCapabilities"],
    &["DeviceAllow"],
    &["SupplementaryGroups"],
    &["ReadWritePaths"],
    &["ExecPaths"],
    &["BindPaths", "BindReadOnlyPaths"],
    &["IPAddressAllow"],
    &["SocketBindAllow"],
    &["StateDirectory"],
    &["RuntimeDirectory"],
    &["ConfigurationDirectory"],
    &["CacheDirectory"],
    &["LogsDirectory"],
];

/// Lay the walls of `daemon`'s manifest over its package's unit, in a
/// drop-in: the one compiler's lines, as a unit of atomos's own says them,
/// each list its package's unit grants emptied first.
///
/// # Errors
///
/// [`Error::Unsupported`] for a daemon whose drop-in cannot say it: a name
/// no service has, a reason of more than a line, a user of the moment, a
/// case of root's that is no package's daemon's, a manifest that says how
/// its program starts, runs or stops or a kind other than its package's
/// unit's, or what a unit of atomos's own could not say; [`Error::Tree`],
/// naming the drop-in.
pub fn packaged(rootfs: &mut Rootfs, daemon: &Packaged) -> Result<(), Error> {
    let unit = daemon.unit();
    // The package's unit this drop-in lies over, as systemd reads the two.
    let text = rootfs
        .read(&format!("{PACKAGED}/{unit}"))
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
    // A package's unit systemd loads nothing of says nothing.
    let shipped = text
        .as_deref()
        .and_then(|text| UnitFile::read(text).ok())
        .unwrap_or_default();
    if let Some(problem) = unsayable_packaged(daemon, text.is_some().then_some(&shipped)) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the hardening of {unit}: {problem}"),
        });
    }
    let mut drop_in = Unit::new();
    drop_in.push(rendered(
        daemon,
        text.as_deref().unwrap_or_default(),
        &shipped,
    ));
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{unit}.d/{HARDENING_DROP_IN}"),
            contents: text_or_refusal(&drop_in, &format!("the hardening of {unit}"))?,
            because: format!("the hardening of {unit}, from its manifest (Q-091, decision 0323)"),
        },
    )
}

/// The drop-in's `[Service]` over `text`, the package's unit, read as
/// `shipped`: why, the layer's slice, how its stop reaches it, who it runs
/// as and what it sees, writes and may use, and the walls -- each list its
/// package's unit grants emptied first -- then the ceiling of tasks and the
/// exposure ceiling the two derive.
fn rendered(daemon: &Packaged, text: &str, shipped: &UnitFile) -> Part {
    let service = Service::declared(daemon.program.clone()).in_layer(daemon.layer);
    let mut draft = Part::new("Service");
    for line in daemon.because {
        draft.comment(*line);
    }
    draft
        .comment("")
        .comment("The unit is not atomos's but its package's (§12a): this drop-in says what the")
        .comment("daemon's manifest grants it, as a unit of atomos's own says it (decision 0323).");
    super::its_slice(&mut draft, &service);
    super::stopping(&mut draft, &service);
    super::who(&mut draft, &service);
    super::its_groups(&mut draft, &service);
    super::directories(&mut draft, &service);
    super::what_it_sees(&mut draft, &service);
    super::paths(&mut draft, &service);
    // Its tasks below, once what its start holds is read.
    super::limited(
        &mut draft,
        &Limits {
            tasks: None,
            ..service.program.limits.clone()
        },
        service.program.kind,
    );
    super::what_was_decided(&mut draft, &service);
    let mut part = with_grants_emptied(&draft);
    if let Some(tasks) = service.program.limits.tasks {
        // Its program's tasks, or what its start holds where that is more,
        // as this drop-in's settings over its package's unit say them
        // (decision 0152 §4): every list of [`GRANTS`] the drop-in's own.
        let start = atomos_config::layers::start_tasks(|key| {
            last(&part, key)
                .or_else(|| shipped.last("Service", key))
                .map(str::to_owned)
        });
        part.directive("TasksMax", u64::from(tasks).max(start).to_string());
    }
    with_ceiling(&mut part, text);
    part
}

/// `draft`, each list of [`GRANTS`] emptied before its first line, by the
/// directive that line says, and those it says nothing of emptied at its
/// end.
fn with_grants_emptied(draft: &Part) -> Part {
    let mut part = Part::new(draft.name());
    let mut emptied: Vec<&[&str]> = Vec::new();
    for line in draft.lines() {
        if let Line::Directive { name, .. } = line
            && let Some(grant) = GRANTS.iter().find(|grant| grant.contains(&name.as_str()))
            && !emptied.contains(grant)
        {
            part.directive(name.as_str(), "");
            emptied.push(*grant);
        }
        part.line(line.clone());
    }
    part.blank()
        .comment("What its package's unit grants beside the manifest, taken back.");
    for grant in GRANTS.iter().filter(|grant| !emptied.contains(*grant)) {
        part.directive(grant[0], "");
    }
    part
}

/// What of `daemon` its drop-in cannot say, if anything -- `shipped`, the
/// package's unit, where the image has it: a name no service has, a reason
/// that is not one line, a user of the moment or a case of root's that is
/// not a package's daemon's, a `/run` of its own for a case that sees the
/// machine's, anything of how its program starts, runs or is told to stop,
/// which is its package's unit's (§12a), a kind other than its package's
/// unit's `Type=`, and whatever a unit of atomos's own could not say of
/// the same manifest.
fn unsayable_packaged(daemon: &Packaged, shipped: Option<&UnitFile>) -> Option<String> {
    let program = &daemon.program;
    if program.name.is_empty()
        || !program
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Some("not a service's name".to_owned());
    }
    if let Some(line) = daemon
        .because
        .iter()
        .find(|line| line.chars().any(char::is_control))
    {
        return Some(format!("{line:?} is not one line"));
    }
    match &program.user {
        User::Dynamic => {
            return Some(
                "a user of the moment is no package's: its daemon runs as the account its \
                 package makes, or as root for one of a package's cases (§12b)"
                    .to_owned(),
            );
        }
        User::Root(case) if !case.packaged() => {
            return Some(format!(
                "{case:?} is a case of a unit atomos writes, not of a daemon a package ships \
                 (§12b)"
            ));
        }
        User::Root(case) if program.own_run.is_some() && case.machine_run().is_some() => {
            return Some(format!(
                "it is shown parts of a /run of its own, and {case:?} sees the machine's: {}",
                case.machine_run().unwrap_or_default()
            ));
        }
        User::Root(_) | User::Fixed(_) => {}
    }
    if says_how_it_runs(program) {
        return Some(
            "its manifest says how its program starts, runs or is told to stop, which its \
             package's unit says (§12a): a drop-in over it says what the daemon may"
                .to_owned(),
        );
    }
    let typed = shipped.map(|unit| unit.last("Service", "Type").unwrap_or("simple"));
    if let Some(typed) = typed.filter(|typed| *typed != program.kind.directive()) {
        return Some(format!(
            "its manifest's kind is {:?}, a unit of Type={}, and its package's unit says \
             Type={typed}",
            program.kind,
            program.kind.directive()
        ));
    }
    unsayable_described(&Service::declared(program.clone()).in_layer(daemon.layer))
}

/// Whether `program` says more than what its drop-in says -- how it
/// starts, runs or is told to stop, which is its package's unit's: every
/// field but its name and description, which the drop-in does not write,
/// its kind, which is its package's unit's `Type=`, and its walls, at the
/// closed end.
fn says_how_it_runs(program: &ProgramManifest) -> bool {
    let walls = ProgramManifest {
        kind: program.kind,
        user: program.user.clone(),
        pids: program.pids,
        slice: program.slice,
        groups: program.groups.clone(),
        directories: program.directories.clone(),
        writable: program.writable.clone(),
        readable: program.readable.clone(),
        hidden: program.hidden.clone(),
        own_run: program.own_run.clone(),
        dev: program.dev,
        devices: program.devices.clone(),
        private_devices: program.private_devices,
        network: program.network,
        netlink: program.netlink,
        capabilities: program.capabilities.clone(),
        clock: program.clock,
        refused_calls: program.refused_calls.clone(),
        helpers: program.helpers,
        mounting: program.mounting,
        exception: program.exception,
        limits: program.limits.clone(),
        ..ProgramManifest::new(program.name.clone(), program.description.clone())
    };
    walls != *program
}
