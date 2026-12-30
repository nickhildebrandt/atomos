// SPDX-License-Identifier: Apache-2.0

//! A pod that reaches its bound of tasks, said by name (decision 0152 as
//! amended 2026-12-28, roadmap M5.271): `atomos-node cluster-tasks` on a
//! member of a site's cluster.
//!
//! The kubelet bounds each pod at the most tasks it may hold
//! (`pod-max-pids`, [`crate::kubelet::Reserved::pod`]) by the pod's control
//! group's `pids.max`. A pod at it is refused a further process or thread
//! by the kernel, which counts the refusal in the pod's group's
//! `pids.events` (`max`, counted in the group whose bound it met and in
//! every group above it, since Linux 6.12) and tells a watcher of the
//! group's directory that the file changed; the program that asked sees
//! `fork(2)` or `clone(2)` fail, and nothing else is told. The kernel says
//! once, the first time a group is refused, "fork rejected by pids
//! controller" with the group's path, which names the pod only by its
//! identifier.
//!
//! So this watches the pods' group ([`Watcher`]), which the kubelet makes in
//! k3s's own with the control-group file system's driver
//! (`workload.slice/k3s.service/kubepods`): every pod's group, as the
//! kubelet names it there ([`uid`]), read again
//! whenever the kernel says one of their files changed or a group was made
//! or removed ([`read`]). A pod refused for the first time is said in the
//! journal ([`POD_TASKS_BOUNDED`]) by its namespace and its name, which the
//! kubelet writes into the name of each of its containers' logs
//! (`/var/log/containers/<name>_<namespace>_<container>-<id>.log`,
//! [`names`]) beside the identifier of the container, whose group in the
//! pod's is named by it ([`named`]) -- the one place a member keeps them that a user
//! of the moment may read and that needs neither the API's token nor
//! containerd's socket, which the watcher holds neither of (Q-497); the
//! directory of the pod's own logs, `/var/log/pods`, is root's alone
//! (measurement 0488). It reads, as a user of the moment reaching local
//! sockets alone -- journald's, so that its entries keep their fields --
//! and writes nothing. A pod whose name cannot be read is said by its
//! identifier, and why.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_catalogue::runtime::evaluate::pod_tasks_at_bound;
use atomos_catalogue::status::Verdict;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::message::node::{POD_TASKS_BOUNDED, POD_TASKS_UNWATCHED};
use atomos_journal::{Journal, Priority};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::inotify::{self, CreateFlags, Event, EventFlags, WatchFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

/// The entry's own fields, in the order they are written.
pub const FIELDS: [&str; 5] = [
    "ATOMOS_POD_NAMESPACE",
    "ATOMOS_POD_NAME",
    "ATOMOS_POD_UID",
    "ATOMOS_POD_TASKS_MAX",
    "ATOMOS_POD_TASKS_REFUSED",
];

/// [`FIELDS`] as the journal's names, each proven one as the crate builds.
const NAMES: [FieldName; 5] = [
    FieldName::new(FIELDS[0]),
    FieldName::new(FIELDS[1]),
    FieldName::new(FIELDS[2]),
    FieldName::new(FIELDS[3]),
    FieldName::new(FIELDS[4]),
];

/// The identifier of the pod whose control group is named `group`, as the
/// kubelet names a pod's group with the control-group file system's driver:
/// `pod` and the identifier as it is -- `pod<uid>`. None for any other
/// name: the groups of the pods' classes of service (`besteffort`,
/// `burstable`), a container's group, named by its identifier.
#[must_use]
pub fn uid(group: &str) -> Option<String> {
    let uid = group.strip_prefix("pod")?;
    (!uid.is_empty()
        && uid
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-'))
    .then(|| uid.to_owned())
}

/// A pod's tasks, as its control group says them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    /// The pod's identifier.
    pub uid: String,
    /// The most tasks it may hold (`pids.max`); none where it is bounded
    /// at nothing of its own (`max`).
    pub most: Option<u64>,
    /// How often it was refused a task at a bound (`pids.events`' `max`).
    pub refused: u64,
}

/// What a control group's files said that is not what Linux writes there.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A directory or a file could not be read.
    #[error("reading {path}")]
    Read {
        /// Where.
        path: String,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
    /// A file says something Linux does not write there.
    #[error("{path} says {said:?}, not {what}")]
    Unsaid {
        /// Where.
        path: String,
        /// What it said.
        said: String,
        /// What was looked for.
        what: &'static str,
    },
    /// The kernel's watch could not be had or waited on.
    #[error("watching {path}")]
    Watch {
        /// What was watched.
        path: String,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
}

/// How often a group was refused a task at a bound, as its `pids.events`
/// says it: the number of its line `max`.
fn refused(events: &str) -> Option<u64> {
    events
        .lines()
        .find_map(|line| line.strip_prefix("max "))
        .and_then(|count| count.parse().ok())
}

/// A group's bound, as its `pids.max` says it: a number, or none for
/// `max`.
fn most(said: &str) -> Result<Option<u64>, std::num::ParseIntError> {
    match said.trim_end() {
        "max" => Ok(None),
        number => number.parse().map(Some),
    }
}

/// Whether `error` says that what was read is gone: not there, or a group
/// the kernel took away while it was open (`ENODEV`, which `cgroup2`
/// answers of a group being removed) -- the pod ended.
fn gone(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
        || error.raw_os_error() == Some(Errno::NODEV.raw_os_error())
}

/// The pods' groups under the pods' group at `root`: each pod's group
/// directly below it, or below the group of its class of service, by its
/// identifier.
///
/// # Errors
///
/// [`Error::Read`] where the pods' group or the group of a class cannot be
/// listed. A group removed as it is listed is left out: the pod ended.
pub fn groups(root: &Path) -> Result<BTreeMap<String, PathBuf>, Error> {
    let mut groups = BTreeMap::new();
    for (name, path) in listed(root)? {
        match uid(&name) {
            Some(uid) => {
                groups.insert(uid, path);
            }
            None => {
                for (name, path) in listed(&path)? {
                    if let Some(uid) = uid(&name) {
                        groups.insert(uid, path);
                    }
                }
            }
        }
    }
    Ok(groups)
}

/// The groups of the pods' classes of service under `root`: every
/// directory below it that is no pod's group.
fn classes(root: &Path) -> Result<Vec<PathBuf>, Error> {
    Ok(listed(root)?
        .into_iter()
        .filter(|(name, _)| uid(name).is_none())
        .map(|(_, path)| path)
        .collect())
}

/// The directories in `directory`, each by its name; none where it was
/// removed as it was listed.
fn listed(directory: &Path) -> Result<Vec<(String, PathBuf)>, Error> {
    Ok(entries(directory)?
        .into_iter()
        .filter(|(_, _, directory)| *directory)
        .map(|(name, path, _)| (name, path))
        .collect())
}

/// Everything in `directory`, each by its name and whether it is a
/// directory; nothing where it is not there.
fn entries(directory: &Path) -> Result<Vec<(String, PathBuf, bool)>, Error> {
    let unread = |source| Error::Read {
        path: directory.display().to_string(),
        source,
    };
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if gone(&error) => return Ok(Vec::new()),
        Err(error) => return Err(unread(error)),
    };
    let mut listed = Vec::new();
    for entry in entries {
        let entry = entry.map_err(unread)?;
        listed.push((
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
            entry.file_type().map_err(unread)?.is_dir(),
        ));
    }
    Ok(listed)
}

/// Every pod's tasks, of the groups `groups` ([`groups`]), by its
/// identifier.
///
/// # Errors
///
/// [`Error::Read`] where a group's files cannot be read but for its
/// having ended, [`Error::Unsaid`] where one says what Linux does not.
pub fn read(groups: &BTreeMap<String, PathBuf>) -> Result<Vec<Reading>, Error> {
    let mut readings = Vec::new();
    for (uid, group) in groups {
        let text = |name: &str| {
            let path = group.join(name);
            match std::fs::read_to_string(&path) {
                Ok(text) => Ok(Some((path, text))),
                Err(error) if gone(&error) => Ok(None),
                Err(source) => Err(Error::Read {
                    path: path.display().to_string(),
                    source,
                }),
            }
        };
        let (Some((events_path, events)), Some((most_path, bound))) =
            (text("pids.events")?, text("pids.max")?)
        else {
            // The pod ended between the listing and the reading.
            continue;
        };
        let unsaid = |path: PathBuf, said: &str, what| Error::Unsaid {
            path: path.display().to_string(),
            said: said.to_owned(),
            what,
        };
        readings.push(Reading {
            uid: uid.clone(),
            refused: refused(&events)
                .ok_or_else(|| unsaid(events_path, &events, "a line `max <n>`"))?,
            most: most(&bound).map_err(|_| unsaid(most_path, &bound, "a number or `max`"))?,
        });
    }
    Ok(readings)
}

/// A pod's namespace and name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    /// Its namespace.
    pub namespace: String,
    /// Its name.
    pub name: String,
}

/// The pods' names by the identifiers of their containers, as the kubelet
/// names each container's log under `containers` (`/var/log/containers`):
/// `<name>_<namespace>_<container>-<id>.log`, where none of a pod's name, a
/// namespace and a container's name holds an underscore (DNS labels or
/// subdomains) and an identifier is hexadecimal.
///
/// # Errors
///
/// [`Error::Read`] where `containers` cannot be listed; none where it is
/// not there, as on a member that has run no container yet.
pub fn names(containers: &Path) -> Result<BTreeMap<String, Name>, Error> {
    Ok(entries(containers)?
        .into_iter()
        .filter_map(|(file, _, _)| {
            let (front, id) = file.strip_suffix(".log")?.rsplit_once('-')?;
            let mut parts = front.split('_');
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some(name), Some(namespace), Some(container), None)
                    if !name.is_empty()
                        && !namespace.is_empty()
                        && !container.is_empty()
                        && !id.is_empty()
                        && id.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
                {
                    Some((
                        id.to_owned(),
                        Name {
                            namespace: namespace.to_owned(),
                            name: name.to_owned(),
                        },
                    ))
                }
                _ => None,
            }
        })
        .collect())
}

/// The name of the pod whose group is `group`, by the first of its
/// containers' groups -- each named by the container's identifier, as runc
/// names one with the control-group file system's driver -- that `names`
/// holds; none where none does, as for a pod whose containers have not
/// started or whose group is gone.
#[must_use]
pub fn named<'a>(group: &Path, names: &'a BTreeMap<String, Name>) -> Option<&'a Name> {
    listed(group)
        .ok()?
        .iter()
        .find_map(|(container, _)| names.get(container))
}

/// The pods already said, by their identifiers, each with whether it was
/// said by its name: each is said once, the first time it is found
/// refused, for as long as its group is there and the watcher runs -- a
/// watcher started again says again each pod refused before, as the
/// kernel's count of a group's refusals never goes back -- and once more
/// by its name where it was said by its identifier alone, as a
/// container's log is linked only once it started, after a pod may have
/// reached its bound.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Said(BTreeMap<String, bool>);

impl Said {
    /// The pods of `readings` refused and not said yet, now counted said by
    /// their identifiers alone; a pod no reading names any more is
    /// forgotten, as its group is gone. A pod is refused where the runtime
    /// catalogue's one evaluator of it judges its count worse than fine, as
    /// `atomos status` judges it.
    pub fn newly<'a>(&mut self, readings: &'a [Reading]) -> Vec<&'a Reading> {
        self.0
            .retain(|uid, _| readings.iter().any(|reading| &reading.uid == uid));
        let mut newly = Vec::new();
        for reading in readings {
            let refused =
                pod_tasks_at_bound(&reading.uid, Some(reading.refused)).verdict != Verdict::Fine;
            if refused && !self.0.contains_key(&reading.uid) {
                self.0.insert(reading.uid.clone(), false);
                newly.push(reading);
            }
        }
        newly
    }

    /// The pods of `readings` said by their identifiers alone, not counting
    /// those `newly` said now.
    #[must_use]
    pub fn unnamed<'a>(&self, readings: &'a [Reading], newly: &[&Reading]) -> Vec<&'a Reading> {
        readings
            .iter()
            .filter(|reading| {
                self.0.get(&reading.uid) == Some(&false)
                    && !newly.iter().any(|said| said.uid == reading.uid)
            })
            .collect()
    }

    /// The pod `uid`, said, now said by its name.
    pub fn named(&mut self, uid: &str) {
        self.0.insert(uid.to_owned(), true);
    }

    /// Whether the pod `uid` was said.
    #[must_use]
    pub fn holds(&self, uid: &str) -> bool {
        self.0.contains_key(uid)
    }
}

/// Says in `journal` that the pod `reading` reached its bound, named
/// `name` where its containers' logs name it, and otherwise by its
/// identifier and why not.
pub fn say(reading: &Reading, name: Result<&Name, &str>, journal: &mut impl Journal) {
    let most = reading
        .most
        .map_or_else(|| "max".to_owned(), |most| most.to_string());
    let refused = reading.refused.to_string();
    let (namespace, pod) = name.map_or(("", ""), |name| {
        (name.namespace.as_str(), name.name.as_str())
    });
    let text = match name {
        Ok(name) => format!(
            "the pod {}/{} reached its bound of {most} tasks and was refused a further one \
             ({refused} so far); the other pods and k3s run on",
            name.namespace, name.name
        ),
        Err(why) => format!(
            "the pod {} reached its bound of {most} tasks and was refused a further one \
             ({refused} so far), its name {why}; the other pods and k3s run on",
            reading.uid
        ),
    };
    let values = [namespace, pod, reading.uid.as_str(), &most, &refused];
    let fields: Vec<(FieldName, &str)> = NAMES
        .iter()
        .cloned()
        .zip(values)
        .filter(|(_, value)| !value.is_empty())
        .collect();
    journal.record(&Entry::new(Priority::Warning, &POD_TASKS_BOUNDED, &text).with(&fields));
}

/// The pods' group watched: every pod's group in it, the groups of the
/// pods' classes, the groups above it where it is not there yet, and the
/// kubelet's containers' logs.
#[derive(Debug)]
pub struct Watcher {
    /// The inotify instance.
    descriptor: OwnedFd,
    /// The pods' group (`/sys/fs/cgroup/workload.slice/k3s.service/kubepods`).
    root: PathBuf,
    /// The kubelet's directory of its containers' logs
    /// (`/var/log/containers`).
    logs: PathBuf,
    /// The pods said.
    said: Said,
    /// The watch of each pod's `pids.events` not said yet, by the pod's
    /// identifier: removed once the pod is said or its group is gone, as
    /// the kernel may keep the watch of a file of a removed group.
    watches: BTreeMap<String, i32>,
    /// The watches of the directories the pods are found through -- the
    /// pods' group, its classes', the group above it watched for its
    /// making, the kubelet's logs or the directory above them: the end of
    /// one (`IN_IGNORED`, of a directory removed) is a change to look
    /// again for, as what was made below it is not watched any more.
    directories: BTreeSet<i32>,
}

/// Why `path` could not be watched, or the watcher waited on: what the
/// kernel answered.
fn unwatched(path: &Path) -> impl FnOnce(Errno) -> Error {
    let path = path.display().to_string();
    move |errno| Error::Watch {
        path,
        source: errno.into(),
    }
}

impl Watcher {
    /// A watcher of the pods' group at `root`, naming pods from their
    /// containers' logs in `logs`.
    ///
    /// # Errors
    ///
    /// [`Error::Watch`] where inotify cannot be had.
    pub fn of(root: &Path, logs: &Path) -> Result<Self, Error> {
        let descriptor = inotify::init(CreateFlags::NONBLOCK).map_err(unwatched(root))?;
        Ok(Self {
            descriptor,
            root: root.to_path_buf(),
            logs: logs.to_path_buf(),
            said: Said::default(),
            watches: BTreeMap::new(),
            directories: BTreeSet::new(),
        })
    }

    /// One look: every group of the pods' group watched, whatever was made
    /// since the last, the watches of the groups gone removed, every pod
    /// read, each refused for the first time said in `journal`, and each
    /// said by its identifier alone said again by its name once its
    /// container's log names it.
    ///
    /// # Errors
    ///
    /// [`Error::Watch`] where a group of the pods' or a pod's cannot be
    /// watched but for its having ended, and what [`groups`] and [`read`]
    /// refuse. What [`names`] refuses is said with each pod it leaves
    /// unnamed.
    pub fn look(&mut self, journal: &mut impl Journal) -> Result<(), Error> {
        // The groups above, from the pods' up to the first that is there,
        // for the making of the next one down: the kubelet makes the pods'
        // group at its first start, and systemd k3s's and the workload's
        // with their first unit.
        let mut above = self.root.clone();
        while let Some(parent) = above.parent().map(Path::to_path_buf) {
            if let Some(watch) = self.watched(&parent, WatchFlags::CREATE)? {
                self.directories.insert(watch);
                break;
            }
            above = parent;
        }
        // The pods' group and its classes' for the groups made and removed
        // in them alone: their own files change at every refusal below
        // them.
        let made = WatchFlags::CREATE | WatchFlags::DELETE;
        let root = self.watched(&self.root.clone(), made)?;
        self.directories.extend(root);
        for class in classes(&self.root)? {
            let class = self.watched(&class, made)?;
            self.directories.extend(class);
        }
        let groups = groups(&self.root)?;
        // Each pod not said yet by its `pids.events` alone, which the
        // kernel tells of at a refusal: not its group, whose other files
        // change at every charge of its memory; a pod said, or gone, no
        // more -- one at its bound is refused again and again, up to a
        // hundred times a second as the kernel tells it.
        for (uid, watch) in std::mem::take(&mut self.watches) {
            if groups.contains_key(&uid) && !self.said.holds(&uid) {
                self.watches.insert(uid, watch);
                continue;
            }
            // Its one refusal is `EINVAL`, of a watch the kernel removed
            // with its file: gone either way.
            let _removed = inotify::remove_watch(&self.descriptor, watch);
        }
        for (uid, group) in groups.iter().filter(|(uid, _)| !self.said.holds(uid)) {
            let watch = self.watched(&group.join("pids.events"), WatchFlags::MODIFY)?;
            self.watches.extend(watch.map(|watch| (uid.clone(), watch)));
        }
        // A pod's name comes with its container's log: its making wakes
        // the watcher, for a pod said by its identifier alone, and the
        // directory's own making where the kubelet has not made it yet.
        // Where it cannot be watched, [`names`] cannot read it either, and
        // each pod it leaves unnamed says why.
        let logs = match inotify::add_watch(&self.descriptor, &self.logs, WatchFlags::CREATE) {
            Err(Errno::NOENT) => {
                let above = self.logs.parent().unwrap_or(Path::new("/"));
                inotify::add_watch(&self.descriptor, above, WatchFlags::CREATE)
            }
            watched => watched,
        };
        self.directories.extend(logs.ok());
        let readings = read(&groups)?;
        let newly = self.said.newly(&readings);
        let unnamed = self.said.unnamed(&readings, &newly);
        if newly.is_empty() && unnamed.is_empty() {
            return Ok(());
        }
        let names =
            names(&self.logs).map_err(|why| format!("not read, as {}", atomos_error::said(&why)));
        let name = |reading: &Reading| match &names {
            Ok(names) => groups
                .get(&reading.uid)
                .and_then(|group| named(group, names))
                .ok_or("not found among the kubelet's containers' logs"),
            Err(why) => Err(why.as_str()),
        };
        for reading in newly {
            let name = name(reading);
            say(reading, name, journal);
            if name.is_ok() {
                self.said.named(&reading.uid);
            }
        }
        for reading in unnamed {
            if let Ok(found) = name(reading) {
                say(reading, Ok(found), journal);
                self.said.named(&reading.uid);
            }
        }
        Ok(())
    }

    /// `path` watched for `flags`, where it is there: its watch, none where
    /// it is not there or is gone.
    fn watched(&self, path: &Path, flags: WatchFlags) -> Result<Option<i32>, Error> {
        match inotify::add_watch(&self.descriptor, path, flags) {
            Ok(watch) => Ok(Some(watch)),
            Err(Errno::NOENT | Errno::NODEV) => Ok(None),
            Err(errno) => Err(unwatched(path)(errno)),
        }
    }

    /// Until the kernel says something watched changed, or `longest`
    /// passes where one is given: whether it said anything the next look
    /// reads ([`Watcher::told`]). What it said is read away by the one
    /// reader of inotify's events ([`inotify::read_events`]), so that the
    /// next wait waits for what comes after.
    ///
    /// # Errors
    ///
    /// [`Error::Watch`] where the instance cannot be waited on or read.
    pub fn waited(&mut self, longest: Option<Duration>) -> Result<bool, Error> {
        self.waited_until(longest.map(Timespec::from).as_ref())
    }

    /// [`Watcher::waited`], for at most `timeout`.
    fn waited_until(&mut self, timeout: Option<&Timespec>) -> Result<bool, Error> {
        let mut watched = [PollFd::new(&self.descriptor, PollFlags::IN)];
        atomos_syscall::event::poll(&mut watched, timeout).map_err(unwatched(&self.root))?;
        let mut buffer = [0_u8; 4096];
        let mut changed = false;
        loop {
            match inotify::read_events(&self.descriptor, &mut buffer) {
                Ok(events) if !events.is_empty() => changed |= self.told(&events),
                Ok(_) | Err(Errno::AGAIN) => return Ok(changed),
                Err(errno) => return Err(unwatched(&self.root)(errno)),
            }
        }
    }

    /// Whether `events` say anything the next look reads: any but a
    /// watch's end (`IN_IGNORED`) -- a name made or removed, a pod's count
    /// written, the queue overflowed (`IN_Q_OVERFLOW`, what came after it
    /// lost) -- and the end of a directory's watch ([`Self::directories`]),
    /// whose directory was removed. The end of a pod's watch alone is not:
    /// one taken away once the pod is said, or of a group whose removal
    /// its class's watch tells.
    fn told(&mut self, events: &[Event]) -> bool {
        let mut changed = false;
        for event in events {
            changed |=
                !event.mask.contains(EventFlags::IGNORED) || self.directories.remove(&event.watch);
        }
        changed
    }
}

/// Watches the pods' group at `root` for as long as the member runs,
/// saying each pod refused a task at its bound in `journal`: a look at the
/// start and after each wait that told something to read, and returns only
/// with why it cannot go on.
///
/// # Errors
///
/// What [`Watcher::look`] and [`Watcher::waited`] refuse.
pub fn watch(
    root: &Path,
    logs: &Path,
    journal: &mut impl Journal,
) -> Result<std::convert::Infallible, Error> {
    let mut watcher = Watcher::of(root, logs)?;
    loop {
        watcher.look(journal)?;
        while !watcher.waited(None)? {}
    }
}

/// `atomos-node cluster-tasks`: [`watch`], and why it could not go on
/// said in `journal` at error level ([`POD_TASKS_UNWATCHED`]) -- false, as
/// it ends with nothing else, for its unit to be started again.
pub fn watched(root: &Path, logs: &Path, journal: &mut impl Journal) -> bool {
    let Err(why) = watch(root, logs, journal);
    let text = format!(
        "the pods' tasks are watched no more, as {}",
        atomos_error::said(&why)
    );
    journal.record(&Entry::new(Priority::Error, &POD_TASKS_UNWATCHED, &text));
    false
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use atomos_journal::Recording;
    use atomos_journal::message::node::{POD_TASKS_BOUNDED, POD_TASKS_UNWATCHED};
    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::*;

    use super::{Error, FIELDS, Name, Reading, Said, Watcher, groups, named, names, read, uid};

    /// A pod's group under `class`, of identifier `uid`, bounded at `most`
    /// and refused `refused` times, holding its container's group `0a1b`.
    fn pod(class: &Path, uid: &str, most: &str, refused: u64) -> std::path::PathBuf {
        let group = class.join(format!("pod{uid}"));
        std::fs::create_dir_all(group.join("0a1b")).expect("made");
        std::fs::write(group.join("pids.max"), format!("{most}\n")).expect("written");
        std::fs::write(group.join("pids.events"), format!("max {refused}\n")).expect("written");
        group
    }

    const FIRST: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
    const SECOND: &str = "11111111-2222-3333-4444-555555555555";

    /// Verifies: REQ-BOOT-226. Technique: partition. Oracle: specification.
    #[test]
    fn a_pod_s_group_is_known_by_the_kubelet_s_name_and_nothing_else_is_a_pod() {
        assert_eq!(
            uid("pod0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0").as_deref(),
            Some(FIRST)
        );
        assert_eq!(
            uid("pod11111111-2222-3333-4444-555555555555").as_deref(),
            Some(SECOND)
        );
        for other in [
            "kubepods",
            "besteffort",
            "burstable",
            "0a1b2c3d4e5f",
            "pod",
            "podzz",
            "pod0f1e.slice",
            "workload-kubepods-besteffort-pod0f1e2d3c_4b5a_6978_8796_a5b4c3d2e1f0.slice",
        ] {
            assert_eq!(uid(other), None, "{other}");
        }
    }

    /// Verifies: REQ-BOOT-226. Technique: partition. Oracle: specification.
    #[test]
    fn every_pod_is_read_in_whichever_class_it_runs_and_an_ended_one_is_left_out() {
        let root = tempfile::tempdir().expect("a directory");
        let besteffort = root.path().join("besteffort");
        pod(&besteffort, FIRST, "4096", 3);
        // A guaranteed pod, directly below the pods' group, bounded at
        // nothing of its own.
        let guaranteed = root.path().join(format!("pod{SECOND}"));
        std::fs::create_dir_all(&guaranteed).expect("made");
        std::fs::write(guaranteed.join("pids.max"), "max\n").expect("written");
        std::fs::write(guaranteed.join("pids.events"), "max 0\n").expect("written");
        // A group whose files are gone: the pod ended as it was read.
        let ended = besteffort.join("pod22");
        std::fs::create_dir_all(&ended).expect("made");
        // A group in a class that is no pod's.
        std::fs::create_dir(besteffort.join("other")).expect("made");
        assert_eq!(groups(root.path()).expect("listed").len(), 3);
        assert_eq!(
            read(&groups(root.path()).expect("listed")).expect("read"),
            vec![
                Reading {
                    uid: FIRST.to_owned(),
                    most: Some(4096),
                    refused: 3,
                },
                Reading {
                    uid: SECOND.to_owned(),
                    most: None,
                    refused: 0,
                },
            ]
        );
        // No pods' group at all: the member has started no pod yet.
        assert_eq!(
            read(&groups(&root.path().join("missing")).expect("listed")).expect("read"),
            Vec::new()
        );
    }

    /// Verifies: REQ-BOOT-226. Technique: partition. Oracle: specification.
    #[test]
    fn a_group_not_there_or_taken_away_while_it_is_read_is_a_pod_that_ended() {
        use atomos_syscall_process::Errno;
        for (error, ended) in [
            (std::io::Error::from(std::io::ErrorKind::NotFound), true),
            (
                std::io::Error::from_raw_os_error(Errno::NODEV.raw_os_error()),
                true,
            ),
            (
                std::io::Error::from_raw_os_error(Errno::ACCESS.raw_os_error()),
                false,
            ),
        ] {
            assert_eq!(super::gone(&error), ended, "{}", atomos_error::said(&error));
        }
    }

    /// Verifies: REQ-BOOT-226. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_group_that_says_what_linux_does_not_is_said_with_its_file() {
        for (most, events, expected) in [
            (
                "many\n",
                "max 0\n",
                "pids.max says \"many\\n\", not a number or `max`",
            ),
            (
                "10\n",
                "maximum 0\n",
                "pids.events says \"maximum 0\\n\", not a line `max <n>`",
            ),
        ] {
            let root = tempfile::tempdir().expect("a directory");
            let group = pod(root.path(), FIRST, "1", 0);
            std::fs::write(group.join("pids.max"), most).expect("written");
            std::fs::write(group.join("pids.events"), events).expect("written");
            let said = read(&groups(root.path()).expect("listed"))
                .expect_err("refused")
                .to_string();
            assert!(said.ends_with(expected), "{said}");
        }
        // A group that cannot be read as text.
        let root = tempfile::tempdir().expect("a directory");
        let group = pod(root.path(), FIRST, "1", 0);
        std::fs::remove_file(group.join("pids.max")).expect("removed");
        std::fs::create_dir(group.join("pids.max")).expect("a directory in its place");
        assert!(matches!(
            read(&groups(root.path()).expect("listed")),
            Err(Error::Read { .. })
        ));
        // A pods' group that is no directory.
        let file = root.path().join("file");
        std::fs::write(&file, "").expect("written");
        assert!(matches!(groups(&file), Err(Error::Read { .. })));
    }

    /// Verifies: REQ-BOOT-226. Technique: partition. Oracle: specification.
    #[test]
    fn a_pod_is_named_by_its_containers_logs_and_its_group_by_its_containers() {
        let logs = tempfile::tempdir().expect("a directory");
        for file in [
            "database-0_shop_postgres-0a1b.log",
            "database-0_shop_postgres-0A1B2C.log",
            "too_many_parts_here-0c.log",
            "_shop_postgres-0d.log",
            "name__postgres-0e.log",
            "name_shop_-0f.log",
            "name_shop_postgres-.log",
            "name_shop_postgres-0g.log",
            "name_shop_postgres0a.log",
            "name_shop_postgres-0a.txt",
        ] {
            std::fs::write(logs.path().join(file), "").expect("written");
        }
        let named_by = names(logs.path()).expect("listed");
        let database = Name {
            namespace: "shop".to_owned(),
            name: "database-0".to_owned(),
        };
        assert_eq!(
            named_by.clone().into_iter().collect::<Vec<_>>(),
            vec![
                ("0A1B2C".to_owned(), database.clone()),
                ("0a1b".to_owned(), database.clone()),
            ]
        );
        assert!(
            names(&logs.path().join("none"))
                .expect("not there yet")
                .is_empty()
        );
        // A pod's group holds its sandbox's group, which has no log, and
        // its containers'.
        let root = tempfile::tempdir().expect("a directory");
        let group = pod(root.path(), FIRST, "10", 0);
        std::fs::create_dir(group.join("ffff")).expect("made");
        assert_eq!(named(&group, &named_by), Some(&database));
        // One whose containers have not started, and one gone.
        let unstarted = pod(root.path(), SECOND, "10", 0);
        std::fs::remove_dir(unstarted.join("0a1b")).expect("removed");
        std::fs::create_dir(unstarted.join("0e0f")).expect("made");
        assert_eq!(named(&unstarted, &named_by), None);
        assert_eq!(named(&root.path().join("gone"), &named_by), None);
    }

    /// Verifies: REQ-BOOT-226. Technique: state-transition. Oracle:
    /// specification.
    #[test]
    fn a_pod_is_said_once_from_its_first_refusal_and_again_only_as_a_new_pod() {
        let reading = |uid: &str, refused| Reading {
            uid: uid.to_owned(),
            most: Some(10),
            refused,
        };
        let mut said = Said::default();
        assert_eq!(said.newly(&[reading(FIRST, 0)]), Vec::<&Reading>::new());
        assert_eq!(said.newly(&[reading(FIRST, 1)]), vec![&reading(FIRST, 1)]);
        assert_eq!(said.newly(&[reading(FIRST, 40)]), Vec::<&Reading>::new());
        // The pod ended; a pod of the same identifier is a pod again.
        assert_eq!(said.newly(&[]), Vec::<&Reading>::new());
        assert_eq!(said.newly(&[reading(FIRST, 2)]), vec![&reading(FIRST, 2)]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Over any history of readings of three pods -- each round a pod's
        /// refusals, or its group gone -- a pod is said exactly where it is
        /// refused and was not said since its group was last gone.
        ///
        /// Verifies: REQ-BOOT-226. Technique: property. Oracle: invariant.
        #[test]
        fn each_pod_is_said_at_the_first_refusal_of_each_of_its_lives(
            history in proptest::collection::vec(
                proptest::collection::vec(proptest::option::of(0_u64..3), 3),
                0..20,
            ),
        ) {
            let mut said = Said::default();
            let mut said_in_its_life = [false; 3];
            for round in history {
                let readings: Vec<Reading> = round
                    .iter()
                    .enumerate()
                    .filter_map(|(pod, refused)| refused.map(|refused| Reading {
                        uid: pod.to_string(),
                        most: None,
                        refused,
                    }))
                    .collect();
                let newly: Vec<String> =
                    said.newly(&readings).into_iter().map(|reading| reading.uid.clone()).collect();
                for (pod, refused) in round.iter().enumerate() {
                    if refused.is_none() {
                        said_in_its_life[pod] = false;
                    }
                    let expected =
                        refused.is_some_and(|refused| refused > 0 && !said_in_its_life[pod]);
                    said_in_its_life[pod] |= expected;
                    prop_assert_eq!(newly.contains(&pod.to_string()), expected);
                }
            }
        }
    }

    /// Verifies: REQ-BOOT-226. Technique: partition. Oracle: specification.
    #[test]
    fn a_refused_pod_is_said_by_name_with_its_bound_and_an_unnamed_one_by_its_identifier() {
        let mut journal = Recording::default();
        let reading = Reading {
            uid: FIRST.to_owned(),
            most: Some(793),
            refused: 12,
        };
        super::say(
            &reading,
            Ok(&Name {
                namespace: "shop".to_owned(),
                name: "database-0".to_owned(),
            }),
            &mut journal,
        );
        super::say(
            &Reading {
                most: None,
                ..reading
            },
            Err("not found among the kubelet's containers' logs"),
            &mut journal,
        );
        let [named, unnamed] =
            <&[_; 2]>::try_from(journal.entries.as_slice()).expect("two entries");
        assert_eq!(named.message, Some(&POD_TASKS_BOUNDED));
        assert_eq!(named.priority, atomos_journal::Priority::Warning);
        assert_eq!(
            named.fields,
            FIELDS
                .iter()
                .map(|field| (*field).to_owned())
                .zip(["shop", "database-0", FIRST, "793", "12"].map(str::to_owned))
                .collect::<Vec<_>>()
        );
        assert!(
            named
                .text
                .starts_with("the pod shop/database-0 reached its bound of 793 tasks")
        );
        assert_eq!(
            unnamed.fields,
            vec![
                ("ATOMOS_POD_UID".to_owned(), FIRST.to_owned()),
                ("ATOMOS_POD_TASKS_MAX".to_owned(), "max".to_owned()),
                ("ATOMOS_POD_TASKS_REFUSED".to_owned(), "12".to_owned()),
            ]
        );
        assert_eq!(
            unnamed.text,
            format!(
                "the pod {FIRST} reached its bound of max tasks and was refused a further one \
                 (12 so far), its name not found among the kubelet's containers' logs; the \
                 other pods and k3s run on"
            )
        );
    }

    /// Verifies: REQ-BOOT-226. Technique: state-transition. Oracle:
    /// specification.
    #[test]
    fn the_watcher_wakes_when_a_pod_is_refused_says_it_by_name_once_and_sees_new_pods() {
        let cgroups = tempfile::tempdir().expect("a directory");
        let workload = cgroups.path().join("workload.slice");
        let k3s = workload.join("k3s.service");
        let root = k3s.join("kubepods");
        let logs = tempfile::tempdir().expect("a directory");
        std::fs::write(logs.path().join("bomb_shop_bomb-0a1b.log"), "").expect("written");
        let mut watcher = Watcher::of(&root, logs.path()).expect("watched");
        let mut journal = Recording::default();
        // Before systemd made the workload's slice and k3s's group, and the
        // kubelet the pods': each watched for its making, from the first
        // group there.
        watcher.look(&mut journal).expect("looked");
        assert!(!watcher.waited(Some(Duration::ZERO)).expect("waited"));
        let class = root.join("besteffort");
        for made in [&workload, &k3s, &root, &class] {
            std::fs::create_dir(made).expect("made");
            assert!(
                watcher
                    .waited(Some(Timeout::Answer.duration()))
                    .expect("woken"),
                "{}",
                made.display()
            );
            watcher.look(&mut journal).expect("looked");
        }
        // A pod made in its class wakes the watcher; it is not refused yet.
        let group = pod(&class, FIRST, "500", 0);
        assert!(
            watcher
                .waited(Some(Timeout::Answer.duration()))
                .expect("woken")
        );
        watcher.look(&mut journal).expect("looked");
        assert_eq!(journal.entries, Vec::new());
        // The kernel counts a refusal in the pod's group's `pids.events`.
        std::fs::write(group.join("pids.events"), "max 1\n").expect("written");
        assert!(
            watcher
                .waited(Some(Timeout::Answer.duration()))
                .expect("woken")
        );
        watcher.look(&mut journal).expect("looked");
        // Said, the pod's next refusal wakes the watcher once more, and from
        // its look on none does: the kernel tells a watch at once, so
        // nothing told now is nothing.
        std::fs::write(group.join("pids.events"), "max 5\n").expect("written");
        assert!(
            watcher
                .waited(Some(Timeout::Answer.duration()))
                .expect("woken")
        );
        watcher.look(&mut journal).expect("looked");
        // The watch removed, the kernel tells that once (`IN_IGNORED`),
        // which is nothing to look again for.
        std::fs::write(group.join("pids.events"), "max 9\n").expect("written");
        assert!(!watcher.waited(Some(Duration::ZERO)).expect("waited"));
        watcher.look(&mut journal).expect("looked");
        assert_eq!(journal.entries.len(), 1, "{:?}", journal.entries);
        assert!(
            journal.entries[0]
                .text
                .starts_with("the pod shop/bomb reached its bound of 500"),
            "{}",
            journal.entries[0].text
        );
    }

    /// Verifies: REQ-BOOT-226. Technique: state-transition. Oracle:
    /// specification.
    #[test]
    fn a_pod_said_by_its_identifier_is_said_by_name_once_its_log_is_there_and_a_gone_one_forgotten()
    {
        let cgroups = tempfile::tempdir().expect("a directory");
        let root = cgroups.path().join("kubepods");
        let class = root.join("besteffort");
        std::fs::create_dir_all(&class).expect("made");
        let logs = tempfile::tempdir().expect("a directory");
        let mut watcher = Watcher::of(&root, logs.path()).expect("watched");
        let mut journal = Recording::default();
        watcher.look(&mut journal).expect("looked");
        // A pod refused, its containers' logs unreadable: said by its
        // identifier and why, and the watch goes on.
        let unnamed = pod(&class, SECOND, "500", 2);
        let file = tempfile::NamedTempFile::new().expect("a file");
        watcher.logs = file.path().to_path_buf();
        assert!(
            watcher
                .waited(Some(Timeout::Answer.duration()))
                .expect("woken")
        );
        watcher.look(&mut journal).expect("looked");
        assert_eq!(journal.entries.len(), 1, "{:?}", journal.entries);
        assert!(
            journal.entries[0].text.contains(&format!(
                "the pod {SECOND} reached its bound of 500 tasks and was refused a further one \
                 (2 so far), its name not read, as reading "
            )),
            "{}",
            journal.entries[0].text
        );
        // Its group gone, its watch is removed with it.
        assert_eq!(watcher.watches.len(), 1);
        std::fs::remove_dir_all(&unnamed).expect("removed");
        watcher.logs = logs.path().to_path_buf();
        watcher.look(&mut journal).expect("looked");
        assert_eq!(watcher.watches.len(), 0, "the pod's watch removed");
        // A pod refused before the kubelet made its directory of logs and
        // linked its container's log: said by its identifier, then by its
        // name once the log is there, and no more.
        let containers = logs.path().join("containers");
        watcher.logs.clone_from(&containers);
        watcher.look(&mut journal).expect("looked");
        let again = pod(&class, SECOND, "500", 3);
        std::fs::remove_dir(again.join("0a1b")).expect("removed");
        watcher.look(&mut journal).expect("looked");
        assert!(
            journal.entries[1]
                .text
                .contains("its name not found among the kubelet's containers' logs"),
            "{:?}",
            journal.entries
        );
        watcher.look(&mut journal).expect("looked");
        assert_eq!(journal.entries.len(), 2, "{:?}", journal.entries);
        // What the kernel told of the pod's making, read away first.
        watcher.waited(Some(Duration::ZERO)).expect("read away");
        std::fs::create_dir(&containers).expect("made");
        assert!(
            watcher
                .waited(Some(Timeout::Answer.duration()))
                .expect("woken by the directory made")
        );
        watcher.look(&mut journal).expect("looked");
        std::fs::create_dir(again.join("0c0d")).expect("made");
        std::fs::write(containers.join("web-1_shop_web-0c0d.log"), "").expect("linked");
        assert!(
            watcher
                .waited(Some(Timeout::Answer.duration()))
                .expect("woken by the log linked")
        );
        watcher.look(&mut journal).expect("looked");
        watcher.look(&mut journal).expect("looked");
        assert_eq!(journal.entries.len(), 3, "{:?}", journal.entries);
        assert!(
            journal.entries[2]
                .text
                .starts_with("the pod shop/web-1 reached its bound of 500 tasks"),
            "{}",
            journal.entries[2].text
        );
    }

    /// Verifies: REQ-BOOT-226. Technique: fault-injection. Oracle:
    /// specification.
    #[test]
    fn the_watch_ends_where_a_group_says_what_linux_does_not_and_says_why() {
        let k3s = tempfile::tempdir().expect("a directory");
        let root = k3s.path().join("kubepods");
        std::fs::create_dir(&root).expect("made");
        let logs = tempfile::tempdir().expect("a directory");
        let mut journal = Recording::default();
        // A look, and nothing told after it.
        let mut watcher = Watcher::of(&root, logs.path()).expect("watched");
        watcher.look(&mut journal).expect("looked");
        assert!(!watcher.waited(Some(Duration::ZERO)).expect("waited"));
        // A pod whose bound is no number ends the watch at its first look.
        let group = pod(&root, FIRST, "1", 0);
        std::fs::write(group.join("pids.max"), "many\n").expect("written");
        assert!(!super::watched(&root, logs.path(), &mut journal));
        let [ended] = <&[_; 1]>::try_from(journal.entries.as_slice()).expect("one entry");
        assert_eq!(ended.priority, atomos_journal::Priority::Error);
        assert_eq!(ended.message, Some(&POD_TASKS_UNWATCHED));
        assert!(
            ended
                .text
                .starts_with("the pods' tasks are watched no more, as ")
                && ended.text.contains("not a number or `max`"),
            "{}",
            ended.text
        );
    }

    /// Verifies: REQ-BOOT-226. Technique: state-transition -- k3s's group
    /// and the pods' removed, as where k3s stops and systemd takes its
    /// group away, and made again. Oracle: specification.
    #[test]
    fn the_pods_group_removed_with_the_group_above_it_and_made_again_is_watched_again() {
        let cgroups = tempfile::tempdir().expect("a directory");
        let k3s = cgroups.path().join("workload.slice").join("k3s.service");
        let root = k3s.join("kubepods");
        std::fs::create_dir_all(&root).expect("made");
        let logs = tempfile::tempdir().expect("a directory");
        let mut watcher = Watcher::of(&root, logs.path()).expect("watched");
        let mut journal = Recording::default();
        watcher.look(&mut journal).expect("looked");
        assert!(!watcher.waited(Some(Duration::ZERO)).expect("waited"));
        // Both gone: the kernel ends their watches, and that alone is a
        // change, as nothing watched is left to tell their making again.
        std::fs::remove_dir(&root).expect("removed");
        std::fs::remove_dir(&k3s).expect("removed");
        assert!(
            watcher
                .waited(Some(Timeout::Answer.duration()))
                .expect("woken by the groups gone")
        );
        watcher.look(&mut journal).expect("looked");
        // Made again, each below one watched now.
        let class = root.join("besteffort");
        for made in [&k3s, &root, &class] {
            std::fs::create_dir(made).expect("made");
            assert!(
                watcher
                    .waited(Some(Timeout::Answer.duration()))
                    .expect("woken"),
                "{}",
                made.display()
            );
            watcher.look(&mut journal).expect("looked");
        }
        // A pod refused in the group made again is said.
        pod(&class, FIRST, "500", 1);
        assert!(
            watcher
                .waited(Some(Timeout::Answer.duration()))
                .expect("woken by the pod")
        );
        watcher.look(&mut journal).expect("looked");
        assert_eq!(journal.entries.len(), 1, "{:?}", journal.entries);
        assert!(
            journal.entries[0]
                .text
                .starts_with(&format!("the pod {FIRST} reached its bound of 500")),
            "{}",
            journal.entries[0].text
        );
    }

    /// Verifies: REQ-BOOT-226. Technique: partition -- each kind of event
    /// the kernel tells. Oracle: inotify(7).
    #[test]
    fn an_overflow_or_a_directory_s_watch_ended_is_a_change_and_a_pod_s_watch_ended_is_not() {
        use atomos_syscall::fs::inotify::{Event, EventFlags};
        let root = tempfile::tempdir().expect("a directory");
        let logs = tempfile::tempdir().expect("a directory");
        let mut watcher = Watcher::of(root.path(), logs.path()).expect("watched");
        watcher.directories.insert(7);
        let event = |watch, mask| Event {
            watch,
            mask,
            cookie: 0,
            name: None,
        };
        // The queue overflowed: what came after is lost, so the groups
        // are read again -- the next look is asked for.
        assert!(watcher.told(&[event(-1, EventFlags::Q_OVERFLOW)]));
        // A pod's count written.
        assert!(watcher.told(&[event(9, EventFlags::MODIFY)]));
        // The end of a pod's watch alone, and of a directory's once.
        assert!(!watcher.told(&[event(9, EventFlags::IGNORED)]));
        assert!(watcher.told(&[event(9, EventFlags::IGNORED), event(7, EventFlags::IGNORED)]));
        assert!(!watcher.told(&[event(7, EventFlags::IGNORED)]));
    }

    /// Verifies: REQ-BOOT-226. Technique: fault-injection -- a wait the
    /// kernel refuses, and a descriptor that is no inotify instance.
    /// Oracle: poll(2), read(2).
    #[test]
    fn a_wait_or_a_read_the_kernel_refuses_ends_the_watch_and_says_why() {
        use atomos_syscall::time::Timespec;
        use atomos_syscall_process::Errno;
        let root = tempfile::tempdir().expect("a directory");
        let logs = tempfile::tempdir().expect("a directory");
        let mut watcher = Watcher::of(root.path(), logs.path()).expect("watched");
        let refused_with = |error: Error, errno: Errno| {
            let said = atomos_error::said(&error);
            assert!(said.starts_with("watching "), "{said}");
            assert!(
                matches!(&error, Error::Watch { source, .. }
                    if source.raw_os_error() == Some(errno.raw_os_error())),
                "{said}"
            );
        };
        // A timeout out of range: the wait is refused.
        let wrong = Timespec {
            tv_sec: 0,
            tv_nsec: -1,
        };
        refused_with(
            watcher.waited_until(Some(&wrong)).expect_err("refused"),
            Errno::INVAL,
        );
        // A directory in the instance's place: ready at once, and its read
        // refused.
        watcher.descriptor = std::fs::File::open(root.path()).expect("opened").into();
        refused_with(
            watcher.waited(Some(Duration::ZERO)).expect_err("refused"),
            Errno::ISDIR,
        );
    }

    /// Verifies: REQ-BOOT-226. Technique: fault-injection. Oracle:
    /// specification.
    #[test]
    fn a_group_that_cannot_be_watched_says_why() {
        let file = tempfile::NamedTempFile::new().expect("a file");
        // A file is no directory to watch what is made below.
        let root = file.path().join("below");
        let mut watcher = Watcher::of(&root, file.path()).expect("an instance");
        let said = watcher
            .look(&mut Recording::default())
            .expect_err("refused")
            .to_string();
        assert!(said.starts_with("watching "), "{said}");
    }
}
