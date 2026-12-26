// SPDX-License-Identifier: Apache-2.0

//! The tests' one helper of its kind: every choice a test's project leaves
//! out written as atomos recommends it, so that a test of something else
//! states only what it is about (Q-518, decision 0100).
//!
//! Compiled for the tests alone -- this crate's own, and every crate's that
//! enables the feature `recommended` as a development dependency -- and
//! never into a program: nothing outside a test fills a choice in. A test
//! of a choice's own refusal reads its files as `atomos validate` does,
//! through [`crate::project`], and never through this.
//!
//! What is filled is what a refusal of the same files proposes
//! ([`crate::choices::Missing::fill`]), each value placed at no line of the
//! file (line 0); for a test that writes its files to disk and runs a
//! command on them, the same proposal written into the files as lines
//! ([`write()`]).

use atomos_yaml::Spanned;

use crate::choices::{Fill, gathered};
use crate::error::Error;
use crate::project::{Entry, MachineFile, Project};
use crate::schema::Config;
use crate::schema::backup::Holds;
use crate::schema::retention::Retention;
use crate::schema::units::{Duration, Share};
use crate::schema::update::Updates;

/// Every missing choice of `project` and of the machines of it `files`
/// are -- each its entry's index in the project, its file's path and the
/// file read -- written into them as recommended: the tests' one way to a
/// project of which they state only what they are about. Where nothing is
/// recommended (D2, rung 5), the answer that weakens least is written:
/// `updates.reachable_from: []`, versions by stick alone; and a site's
/// `people`, a fact nothing recommends, as one, which nothing a test of
/// something else derives from.
///
/// # Errors
///
/// As [`crate::choices::settle`], for a choice written where it does not
/// apply.
pub fn fill(
    project: &mut Project,
    project_path: &str,
    files: &mut [(usize, String, MachineFile)],
) -> Result<(), Error> {
    let missing = {
        let read: Vec<(&Entry, &str, &MachineFile)> = files
            .iter()
            .map(|(index, path, file)| (&project.machines[*index], path.as_str(), file))
            .collect();
        gathered(project, project_path, &read)?.2
    };
    for missing in missing {
        written(project, files, missing.fill);
    }
    Ok(())
}

/// Every machine of the project `project_source`, read from `project_path`,
/// that `machines` names -- each with its file's path and its text, in the
/// project's order -- assembled with every choice either leaves out written
/// as recommended.
///
/// # Errors
///
/// As [`crate::project::read`], [`crate::project::machine`], [`fill`] and
/// [`crate::project::assemble_every`]; a machine the project has no entry
/// for.
pub fn assembled(
    project_path: &str,
    project_source: &str,
    machines: &[(&str, &str, &str)],
) -> Result<Vec<Config>, Error> {
    let project = crate::project::read(project_path, project_source)?;
    assembled_in(project, project_path, project_source, machines)
}

/// [`assembled`], of the project `project` already read from
/// `project_source`.
fn assembled_in(
    mut project: crate::project::Project,
    project_path: &str,
    project_source: &str,
    machines: &[(&str, &str, &str)],
) -> Result<Vec<Config>, Error> {
    let mut files = Vec::with_capacity(machines.len());
    for (name, path, text) in machines {
        let Some(index) = project
            .machines
            .iter()
            .position(|entry| entry.name.value == *name)
        else {
            return Err(unknown(project_path, project_source, name));
        };
        files.push((
            index,
            (*path).to_owned(),
            crate::project::machine(path, text)?,
        ));
    }
    fill(&mut project, project_path, &mut files)?;
    let read = files
        .into_iter()
        .map(|(index, path, file)| (&project.machines[index], path, file))
        .collect();
    Ok(
        crate::project::assemble_every(&project, project_path, read)?
            .into_iter()
            .map(|(_, _, config)| config)
            .collect(),
    )
}

/// A value written at no line of a file: line 0.
fn nowhere<T>(value: T) -> Spanned<T> {
    Spanned::new(value, atomos_yaml::Location::UNKNOWN)
}

/// The refusal of a machine the project has no entry for.
fn unknown(project_path: &str, project_source: &str, name: &str) -> Error {
    crate::error::Invalid {
        path: project_path.to_owned(),
        location: crate::error::Location { line: 0, column: 0 },
        field: "machines".to_owned(),
        problem: format!("no machine called {name:?}"),
        expected: "the machine the test reads".to_owned(),
        found: project_source.to_owned(),
        remedy: "name a machine of the project".to_owned(),
    }
    .at()
}

/// The file of the machine whose entry is the project's `index`th, where
/// it was read.
fn file(files: &mut [(usize, String, MachineFile)], index: usize) -> Option<&mut MachineFile> {
    files
        .iter_mut()
        .find(|(entry, _, _)| *entry == index)
        .map(|(_, _, file)| file)
}

/// The project's `location.lookup` written as `lookup`: in its block where
/// one is written, with a key, and in a block of its own where none is -- a
/// service recommended takes no key.
fn chosen_location(project: &mut Project, lookup: crate::schema::location::Lookup) {
    match project.location.as_mut() {
        Some(written) => written.value.lookup = Some(nowhere(lookup)),
        None => {
            project.location = Some(nowhere(crate::schema::location::Location {
                lookup: Some(nowhere(lookup)),
                key: None,
            }));
        }
    }
}

/// `change` made to the machine file at `index` of `files`.
fn changed(
    files: &mut [(usize, String, MachineFile)],
    index: usize,
    change: impl FnOnce(&mut MachineFile),
) {
    if let Some(file) = file(files, index) {
        change(file);
    }
}

/// One missing choice written as recommended.
fn written(project: &mut Project, files: &mut [(usize, String, MachineFile)], fill: Fill) {
    let days = |days: u64| Some(nowhere(Duration::of_days(days)));
    match fill {
        Fill::Target(index, target) => changed(files, index, |file| {
            file.target = Some(nowhere(target));
        }),
        Fill::Keyboard(index, keyboard) => changed(files, index, |file| {
            file.keyboard = Some(nowhere(keyboard));
        }),
        Fill::Locale(index, locale) => changed(files, index, |file| {
            file.locale = Some(nowhere(locale));
        }),
        Fill::Sleep(index, sleep) => changed(files, index, |file| {
            file.sleep = Some(nowhere(sleep));
        }),
        Fill::FileCache(index, percent) => changed(files, index, |file| {
            file.file_cache = Share::of(percent).map(nowhere);
        }),
        Fill::State(index, pool) => changed(files, index, |file| {
            file.pools[pool].holds = Some(nowhere(Holds::State));
        }),
        Fill::Updates(index, networks) => changed(files, index, |file| {
            file.updates = Some(nowhere(Updates {
                reachable_from: nowhere(networks.into_iter().map(nowhere).collect()),
            }));
        }),
        Fill::Shell(index, user, shell) => changed(files, index, |file| {
            file.users[user].shell = Some(nowhere(shell));
        }),
        Fill::Site(name, timezone) => project.sites.push(crate::project::Site {
            name: nowhere(name),
            timezone: nowhere(timezone),
            country: None,
            position: None,
            rooms: Vec::new(),
            power_feeds: None,
            people: Some(nowhere(1)),
            cluster: None,
        }),
        Fill::People(index) => {
            if let Some(site) = project.sites.get_mut(index) {
                site.people = Some(nowhere(1));
            }
        }
        Fill::Proprietary(taken) => project.proprietary = Some(nowhere(taken)),
        Fill::Location(lookup) => chosen_location(project, lookup),
        Fill::TimeServers(servers) => {
            project.time = Some(nowhere(crate::schema::time::Time {
                servers: servers.into_iter().map(nowhere).collect(),
            }));
        }
        Fill::Threats(feeds) => {
            project.threats = Some(nowhere(
                feeds
                    .into_iter()
                    .map(|feed| crate::schema::threats::Threat::feed(nowhere(feed)))
                    .collect(),
            ));
        }
        Fill::Backup(every, keep) => {
            project.backup = Some(nowhere(crate::schema::backup::Settings {
                every: days(every),
                keep: days(keep),
            }));
        }
        Fill::BackupEvery(every) => {
            if let Some(settings) = project.backup.as_mut() {
                settings.value.every = days(every);
            }
        }
        Fill::BackupKeep(keep) => {
            if let Some(settings) = project.backup.as_mut() {
                settings.value.keep = days(keep);
            }
        }
        Fill::Retention(periods) => {
            let block = &mut project
                .retention
                .get_or_insert_with(|| nowhere(Retention::default()))
                .value;
            for (class, kept) in periods {
                *block.written_mut(class) = days(kept);
            }
        }
        Fill::Plane(machine) => project.plane = Some(nowhere(machine)),
        Fill::Tunnel(network, peer, tunnel) => {
            if let Some(tunnelled) = project.networks[network].wireguard.as_mut() {
                tunnelled.value.peers.value[peer].tunnel = Some(nowhere(tunnel));
            }
        }
        Fill::Deadlines(deadline, exploited) => {
            chosen_deadlines(project, Some(deadline), Some(exploited));
        }
        Fill::Deadline(deadline) => chosen_deadlines(project, Some(deadline), None),
        Fill::DeadlineExploited(exploited) => chosen_deadlines(project, None, Some(exploited)),
        Fill::Maintenance(index) => changed(files, index, |file| {
            file.maintenance = Some(nowhere(atomos_maintenance::Maintenance::Any));
        }),
        Fill::Platform(fill) => platform_written(project, fill),
    }
}

/// What the helper writes for a workload's `memory`, which nothing
/// recommends: an amount a test of something else derives nothing from.
pub const FILLED_MEMORY: std::num::NonZeroU64 = match std::num::NonZeroU64::new(512 << 20) {
    Some(bytes) => bytes,
    None => panic!("a filled memory is more than none"),
};

/// What the helper writes for a database's `connection_limit`, which
/// nothing recommends.
pub const FILLED_CONNECTIONS: u32 = 10;

/// One missing choice of an entry or a workload written as recommended, or
/// where nothing recommends it, as the helper fills it.
fn platform_written(project: &mut Project, fill: crate::workload::choices::Fill) {
    use crate::workload::choices::Fill as Chosen;
    let sized =
        |bytes: std::num::NonZeroU64| Some(nowhere(crate::schema::units::Size::of_bytes(bytes)));
    let placed = |machines: Vec<String>| Some(nowhere(machines.into_iter().map(nowhere).collect()));
    match fill {
        Chosen::ClusterMachines(index, machines) => {
            project.database_clusters[index].machines = placed(machines);
        }
        Chosen::ClusterMemory(index, bytes) => {
            project.database_clusters[index].memory = sized(bytes);
        }
        Chosen::ConnectionLimit(index, database) => {
            project.database_clusters[index].databases.value[database].connection_limit =
                Some(nowhere(FILLED_CONNECTIONS));
        }
        Chosen::StoreMemory(index, bytes) => {
            project.key_value_stores[index].memory = sized(bytes);
        }
        Chosen::StoreMachines(index, machines) => {
            project.key_value_stores[index].machines = placed(machines);
        }
        Chosen::VolumeMachines(index, machines) => {
            project.volumes[index].machines = placed(machines);
        }
        Chosen::Replicas(index, replicas) => {
            project.workloads[index].replicas = Some(nowhere(replicas));
        }
        Chosen::WorkloadMemory(index) => {
            project.workloads[index].memory = sized(FILLED_MEMORY);
        }
        Chosen::Restore(index, used, restore) => {
            project.workloads[index].uses[used].restore = Some(nowhere(restore));
        }
    }
}

/// The project's `updates` deadlines written where a missing one is, in
/// days: the block made where it is not there.
fn chosen_deadlines(project: &mut Project, deadline: Option<u64>, exploited: Option<u64>) {
    let days = |days: u64| Some(nowhere(Duration::of_days(days)));
    let updates = project.updates.get_or_insert_with(|| {
        nowhere(crate::schema::update::Deadlines {
            restart_within: None,
            restart_within_exploited: None,
        })
    });
    if let Some(deadline) = deadline {
        updates.value.restart_within = days(deadline);
    }
    if let Some(exploited) = exploited {
        updates.value.restart_within_exploited = days(exploited);
    }
}

/// The machine `name` of the project `project_source`, read from its file's
/// text `source` and assembled with every other machine of the project,
/// each of whose files is empty -- every choice either leaves out written
/// as recommended.
///
/// # Errors
///
/// As [`assembled`].
pub fn machine(project_source: &str, name: &str, source: &str) -> Result<Config, Error> {
    let project = crate::project::read(crate::project::FILE, project_source)?;
    let entries: Vec<(String, String)> = project
        .machines
        .iter()
        .map(|entry| (entry.name.value.clone(), entry.file()))
        .collect();
    let machines: Vec<(&str, &str, &str)> = entries
        .iter()
        .map(|(entry, path)| {
            let text = if entry == name { source } else { "" };
            (entry.as_str(), path.as_str(), text)
        })
        .collect();
    let Some(index) = entries.iter().position(|(entry, _)| entry == name) else {
        return Err(unknown(crate::project::FILE, project_source, name));
    };
    let mut every = assembled(crate::project::FILE, project_source, &machines)?;
    Ok(every.swap_remove(index))
}

/// Every machine of the project `project_source`, each read from its text
/// in `sources` in the order the project lists them, and assembled -- every
/// choice they leave out written as recommended.
///
/// # Errors
///
/// As [`assembled`].
pub fn every(project_source: &str, sources: &[&str]) -> Result<Vec<Config>, Error> {
    let project = crate::project::read(crate::project::FILE, project_source)?;
    let entries: Vec<(String, String)> = project
        .machines
        .iter()
        .map(|entry| (entry.name.value.clone(), entry.file()))
        .collect();
    let machines: Vec<(&str, &str, &str)> = entries
        .iter()
        .zip(sources)
        .map(|((name, path), text)| (name.as_str(), path.as_str(), *text))
        .collect();
    assembled(crate::project::FILE, project_source, &machines)
}

/// Every machine of the project `project_source`, each read from the text
/// `files` holds under its name -- a machine it names nothing for from an
/// empty file -- and assembled, in the project's order, every choice they
/// leave out written as recommended.
///
/// # Errors
///
/// As [`assembled`].
pub fn by_name(project_source: &str, files: &[(&str, &str)]) -> Result<Vec<Config>, Error> {
    let project = crate::project::read(crate::project::FILE, project_source)?;
    let entries: Vec<(String, String)> = project
        .machines
        .iter()
        .map(|entry| (entry.name.value.clone(), entry.file()))
        .collect();
    let machines: Vec<(&str, &str, &str)> = entries
        .iter()
        .map(|(name, path)| {
            let text = files
                .iter()
                .find_map(|(named, text)| (named == name).then_some(*text))
                .unwrap_or_default();
            (name.as_str(), path.as_str(), text)
        })
        .collect();
    assembled(crate::project::FILE, project_source, &machines)
}

/// The machine `name`'s file `source`, `path`, read as the one machine of a
/// project that declares nothing else ([`crate::project::alone`]) -- every
/// choice it leaves out written as recommended.
///
/// # Errors
///
/// As [`assembled`].
pub fn alone(path: &str, name: &str, source: &str) -> Result<Config, Error> {
    assembled_in(
        crate::project::lone(name)?,
        crate::project::FILE,
        &crate::project::alone_s(name),
        &[(name, path, source)],
    )
    .map(|mut one| one.remove(0))
}

/// The machine `gw`'s file `source`, `gw.atomos.yaml`, in a project whose
/// file is `blocks` -- its domain, sites, networks, backups -- with its name
/// and its one machine, `gw`, written after them, so that a line of
/// `blocks` is the project file's line: a test's machine on a project's
/// blocks, every choice either leaves out written as recommended.
///
/// # Errors
///
/// As [`machine`].
pub fn on(blocks: &str, source: &str) -> Result<Config, Error> {
    machine(&project_of(blocks), "gw", source)
}

/// The project file whose blocks are `blocks`, with its name and its one
/// machine, `gw`, after them.
#[must_use]
pub fn project_of(blocks: &str) -> String {
    format!("{blocks}name: gw\nmachines:\n  - name: gw\n    instances: one\n")
}

/// Every choice the files at `path` leave out written into them, each line
/// where a refusal of the same files proposes it and as it proposes it
/// ([`crate::choices::Missing::text`] after
/// [`crate::choices::Missing::after`]): the same helper for a test that
/// writes its files to a directory and runs a command on them, as
/// `atomos validate` reads them. `path` is a project's directory, its
/// project file or a machine's file beside one -- the project file and the
/// file of every machine of it there -- or a machine's file with no project
/// beside it, read as the one machine of a project that declares nothing
/// else.
///
/// # Errors
///
/// A file that cannot be read or written; one the reader refuses, or a
/// choice written where it does not apply, said as the reader says it.
pub fn write(path: &std::path::Path) -> Result<(), std::io::Error> {
    let refused = std::io::Error::other::<Error>;
    let directory = if path.is_dir() {
        path.to_owned()
    } else {
        path.parent()
            .map_or_else(std::path::PathBuf::new, std::path::Path::to_path_buf)
    };
    let project_file = directory.join(crate::project::FILE);
    let mut paths = Vec::new();
    let missing = if project_file.is_file() {
        let shown = project_file.display().to_string();
        let project = crate::project::read(&shown, &std::fs::read_to_string(&project_file)?)
            .map_err(refused)?;
        paths.push(shown.clone());
        let mut read = Vec::new();
        for entry in &project.machines {
            let file = directory.join(entry.file());
            let display = file.display().to_string();
            // A router pair's members are of one file: its choices written
            // once (decision 0128).
            if file.is_file() && !paths.contains(&display) {
                let machine = crate::project::machine(&display, &std::fs::read_to_string(&file)?)
                    .map_err(refused)?;
                paths.push(display.clone());
                read.push((entry, display, machine));
            }
        }
        let read: Vec<(&Entry, &str, &MachineFile)> = read
            .iter()
            .map(|(entry, display, machine)| (*entry, display.as_str(), machine))
            .collect();
        gathered(&project, &shown, &read).map_err(refused)?.2
    } else {
        let display = path.display().to_string();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".atomos.yaml"))
            .unwrap_or("machine");
        let project = crate::project::lone(name).map_err(refused)?;
        let machine =
            crate::project::machine(&display, &std::fs::read_to_string(path)?).map_err(refused)?;
        paths.push(display.clone());
        gathered(
            &project,
            crate::project::FILE,
            &[(&project.machines[0], &display, &machine)],
        )
        .map_err(refused)?
        .2
    };
    for shown in paths {
        // A count only the project knows is proposed as a placeholder,
        // which the reader refuses: written here, for a test's project, as
        // one.
        let mut lines: Vec<(u64, String)> = missing
            .iter()
            .filter(|missing| missing.path == shown)
            .map(|missing| {
                (
                    missing.after,
                    missing.text.replace(crate::choices::COUNT, "1"),
                )
            })
            .collect();
        if lines.is_empty() {
            continue;
        }
        // The last first, so that a line's number is still its own; of two
        // after the same line, the later first, so that both stand in the
        // order the refusal says them.
        lines.reverse();
        lines.sort_by_key(|(after, _)| std::cmp::Reverse(*after));
        let mut text: Vec<String> = std::fs::read_to_string(&shown)?
            .lines()
            .map(str::to_owned)
            .collect();
        for (after, written) in lines {
            let at = usize::try_from(after).map_or(text.len(), |after| after.min(text.len()));
            for (offset, line) in written.lines().enumerate() {
                text.insert(at + offset, line.to_owned());
            }
        }
        std::fs::write(&shown, text.join("\n") + "\n")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Fill, written};
    use crate::schema::Target;
    use crate::schema::system::Sleep;
    use crate::schema::wireguard::Tunnel;

    #[test]
    fn a_choice_of_a_file_or_a_block_not_read_writes_nothing() {
        // A refusal proposes a choice of a file it read, and of a block
        // written: asked of none, nothing is written and nothing else is.
        let source = "name: solo\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  - name: \
                      lan\n    range: 192.168.10.0/24\nmachines:\n  - name: solo\n    instances: \
                      one\n";
        let mut project = crate::project::read(crate::project::FILE, source).expect("it reads");
        let mut files = Vec::new();
        for fill in [
            Fill::Target(0, Target::Installation),
            Fill::Keyboard(0, "us".to_owned()),
            Fill::Locale(0, "C.UTF-8".to_owned()),
            Fill::Sleep(0, Sleep::Allowed),
            Fill::FileCache(0, 50),
            Fill::State(0, 0),
            Fill::Updates(0, Vec::new()),
            Fill::Shell(0, 0, "/bin/bash".to_owned()),
            Fill::BackupEvery(1),
            Fill::BackupKeep(90),
            Fill::Tunnel(0, 0, Tunnel::Split),
            Fill::People(1),
        ] {
            written(&mut project, &mut files, fill);
        }
        assert!(files.is_empty());
        assert_eq!(project.sites.len(), 1);
        assert!(project.backup.is_none());
        assert!(project.networks[0].wireguard.is_none());
    }

    #[test]
    fn each_restart_within_asked_alone_is_written_beside_the_one_there() {
        // Requirement: M9.63 -- the project's two waits, each asked where
        // the other is written, written as recommended. Technique:
        // equivalence partitioning over which is asked. Oracle: the
        // block's two values, in seconds.
        let source = "name: solo\nsites:\n  - name: here\n    timezone: UTC\nmachines:\n  - \
                      name: solo\n    instances: one\n";
        let mut project = crate::project::read(crate::project::FILE, source).expect("it reads");
        let mut files = Vec::new();
        written(&mut project, &mut files, Fill::DeadlineExploited(2));
        let seconds = |project: &crate::project::Project| {
            let updates = &project.updates.as_ref().expect("the block made").value;
            (
                updates
                    .restart_within
                    .as_ref()
                    .map(|within| within.value.seconds()),
                updates
                    .restart_within_exploited
                    .as_ref()
                    .map(|within| within.value.seconds()),
            )
        };
        assert_eq!(seconds(&project), (None, Some(2 * 86_400)));
        written(&mut project, &mut files, Fill::Deadline(7));
        assert_eq!(seconds(&project), (Some(7 * 86_400), Some(2 * 86_400)));
        assert!(files.is_empty());
    }
}
