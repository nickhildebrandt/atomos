// SPDX-License-Identifier: Apache-2.0

//! The environment's description (roadmap M24.72; basebuildplan §3.5):
//! what a recipe's build sees, read by the sandbox itself where the
//! programs would read it -- in their namespaces, under their
//! confinement, just before the first of them starts -- and kept in one
//! canonical form, whose digest is to go into every key a recipe's result
//! is kept under: no key holds it yet, and nothing outside the tests asks
//! for it (roadmap M24.72, its waits).
//!
//! Never written by hand: a change of the sandbox that changes what a
//! build sees changes the description; once the digest is in the keys, it
//! changes every key and every recipe is built again, and a change that
//! does not changes nothing, which the canary recipes, rebuilt and
//! compared, are to prove (M24.72's waits).
//!
//! The form is lines of three fields apart by tabs -- what is described,
//! which of it, and its value quoted (`atomos_terminal_text`), so that no
//! value of the machine ends a field or a line -- in the order the probe
//! reads them, each part's lines in the order of their names.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::Path;

use atomos_terminal_text::Foreign;

use super::Error;

/// A description, read back: its record and the SHA-256 of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Description {
    /// The record, as the probe wrote it.
    pub record: Vec<u8>,
    /// Its SHA-256: what a recipe's key is to hold of the environment it
    /// was built in, once the keys take it (roadmap M24.72, its waits).
    pub digest: [u8; 32],
}

impl Description {
    /// The description of `record`.
    #[must_use]
    pub fn of(record: Vec<u8>) -> Self {
        let digest = atomos_cryptography::digest::content(&record);
        Self { record, digest }
    }
}

/// The limits of proc(5)'s `limits` the sandbox fixes; the others are the
/// build machine's, and named as such (docs/build/sandbox.md).
const LIMITS: [&str; 6] = [
    "Max file size",
    "Max data size",
    "Max stack size",
    "Max core file size",
    "Max processes",
    "Max open files",
];

/// The places whose file systems a build writes to, described by what
/// `statfs(2)` says of each: the recipe's places, its home and `/dev/shm`.
const PLACES: [&str; 6] = [
    atomos_recipe::plan::SOURCE,
    atomos_recipe::plan::BUILD,
    atomos_recipe::plan::DESTINATION,
    "/tmp",
    super::hermetic::HOME,
    "/dev/shm",
];

/// The fields of proc(5)'s `status` that say what holds the process:
/// its mask, its privileges, its capabilities and its filters.
const STATUS: [&str; 8] = [
    "Umask",
    "NoNewPrivs",
    "Seccomp",
    "CapInh",
    "CapPrm",
    "CapEff",
    "CapBnd",
    "CapAmb",
];

/// What a Linux security module says holds the process, by the file of
/// proc(5) it says it in: the context the stacked modules give it --
/// `SELinux`'s, Smack's -- and `AppArmor`'s own, each as it is now and as
/// it is set for the program it starts next (`exec`), which is the build's
/// program: the probe reads them in the sandbox's last process before the
/// first program, where a module's change of context at `execve(2)` is
/// set. A build machine whose module confines a build otherwise --
/// `SELinux` that refuses memory both written and run, which a JIT's probe
/// in a configuration tries -- describes another machine.
const SECURITY: [(&str, &str); 4] = [
    ("current", "/proc/self/attr/current"),
    ("exec", "/proc/self/attr/exec"),
    ("apparmor", "/proc/self/attr/apparmor/current"),
    ("apparmor exec", "/proc/self/attr/apparmor/exec"),
];

/// The kernel's settings a build reads, by their path under `/proc/sys`:
/// where it lays a program's memory out, how many bits of it are random,
/// and what it refuses of links, named pipes and files in a directory
/// others may write. The sandbox shows each as one value of its own
/// ([`super::hermetic::SETTINGS`], acts-r9 2026-12-30 07:42), so they are
/// the same in every description; one shown again as the build machine's
/// own is read here as such, and moves the description where machines
/// differ in it.
const SETTINGS: [&str; 7] = [
    "kernel/randomize_va_space",
    "vm/mmap_rnd_bits",
    "vm/mmap_rnd_compat_bits",
    "fs/protected_fifos",
    "fs/protected_hardlinks",
    "fs/protected_regular",
    "fs/protected_symlinks",
];

/// Variables, each its name and its value, in their order.
type Variables = [(OsString, OsString)];

/// The record of what a program started now would see: given the
/// variables the sandbox gives it over the build's own and those it gives
/// where the build names none, `over` and `under`, each in their order,
/// and the filter it would run under, by its instructions.
pub(super) fn describe(
    (over, under): (&Variables, &Variables),
    filter: &[atomos_syscall::seccomp::Instruction],
) -> Vec<u8> {
    let mut record = String::new();
    let mut line = |part: &str, name: &str, value: &[u8]| {
        let _ = writeln!(record, "{part}\t{name}\t{}", Foreign::from(value).quoted());
    };
    let names = atomos_syscall::system::uname().map(|names| {
        [
            ("system", names.system),
            ("node", names.node),
            ("release", names.release),
            ("version", names.version),
            ("machine", names.machine),
            ("domain", names.domain),
        ]
        .map(|(name, value)| (name.to_owned(), value))
        .to_vec()
    });
    for (name, value) in listed(names) {
        line("uname", &name, &value);
    }
    line(
        "sysinfo",
        "memory",
        said(atomos_syscall::system::total_memory()).as_bytes(),
    );
    line(
        "affinity",
        "processors",
        said(
            atomos_syscall::process::getpid()
                .and_then(atomos_syscall::process::sched_getaffinity)
                .map(|processors| format!("{processors:?}")),
        )
        .as_bytes(),
    );
    for (place, _) in super::hermetic::files() {
        let path = Path::new("/").join(place);
        let contents =
            std::fs::read(&path).unwrap_or_else(|error| atomos_error::said(&error).into_bytes());
        line("file", &format!("/{place}"), &contents);
    }
    for (part, variables) in [("environment", over), ("default", under)] {
        for (name, value) in variables {
            line(part, &name.to_string_lossy(), value.as_encoded_bytes());
        }
    }
    let table = atomos_mounts::table().map(|table| {
        mounts(&table)
            .into_iter()
            .map(|(name, value)| (name, value.into_bytes()))
            .collect()
    });
    for (name, value) in listed(table) {
        line("mount", &name, &value);
    }
    for (name, values) in limits(&std::fs::read_to_string("/proc/self/limits")) {
        line("limit", &name, values.as_bytes());
    }
    for (field, value) in status(&std::fs::read_to_string("/proc/self/status")) {
        line("status", &field, value.as_bytes());
    }
    for (name, path) in SECURITY {
        line(
            "security",
            name,
            read_or_said(Path::new(path)).trim_ascii_end(),
        );
    }
    for (setting, value) in settings(read_or_said) {
        line("setting", setting, value.trim_ascii_end());
    }
    line(
        "filter",
        "sha256",
        atomos_hexadecimal::encode(filtered(filter)).as_bytes(),
    );
    for map in ["uid_map", "gid_map", "setgroups"] {
        let read = std::fs::read_to_string(format!("/proc/self/{map}"));
        line("ids", map, ids(map, &read).as_bytes());
    }
    for place in PLACES {
        line("place", place, statfs(Path::new(place)).as_bytes());
    }
    for device in devices(Path::new("/dev")) {
        line("device", &device.0, device.1.as_bytes());
    }
    record.into_bytes()
}

/// The kernel's settings of [`SETTINGS`], each as `read` reads it by its
/// path.
fn settings(read: impl Fn(&Path) -> Vec<u8>) -> Vec<(&'static str, Vec<u8>)> {
    SETTINGS
        .iter()
        .map(|setting| (*setting, read(&Path::new("/proc/sys").join(setting))))
        .collect()
}

/// The first line where `second` differs from `first`, as each says it:
/// what changed of what a build sees.
pub(super) fn first_difference(first: &[u8], second: &[u8]) -> String {
    let lines = |record: &[u8]| -> Vec<String> {
        String::from_utf8_lossy(record)
            .lines()
            .map(str::to_owned)
            .collect()
    };
    let (first, second) = (lines(first), lines(second));
    let at = first
        .iter()
        .zip(&second)
        .position(|(one, other)| one != other)
        .unwrap_or_else(|| first.len().min(second.len()));
    let shown = |line: Option<&String>| line.map_or("nothing", String::as_str).replace('\t', " ");
    format!(
        "{} where it was {}",
        shown(second.get(at)),
        shown(first.get(at))
    )
}

/// The limits of [`LIMITS`] in proc(5)'s `limits` as `read`, each its name
/// and its soft and hard values; the error, where it could not be read --
/// never nothing, which a machine that hides them would share with one
/// that has none.
fn limits(read: &Result<String, std::io::Error>) -> Vec<(String, String)> {
    match read {
        Ok(limits) => limits
            .lines()
            .skip(1)
            .filter_map(|limit| {
                let (name, values) = limit.split_at(limit.len().min(26));
                LIMITS
                    .contains(&name.trim())
                    .then(|| (name.trim().to_owned(), values.trim().to_owned()))
            })
            .collect(),
        Err(error) => vec![("error".to_owned(), atomos_error::said(error))],
    }
}

/// The fields of [`STATUS`] in proc(5)'s `status` as `read`, each its
/// name and its value, `absent` where this kernel has no such field; the
/// error, where it could not be read.
fn status(read: &Result<String, std::io::Error>) -> Vec<(String, String)> {
    match read {
        Ok(status) => STATUS
            .iter()
            .map(|&field| {
                let value = status
                    .lines()
                    .find_map(|found| found.strip_prefix(field)?.strip_prefix(':'))
                    .map_or("absent", str::trim);
                (field.to_owned(), value.to_owned())
            })
            .collect(),
        Err(error) => vec![("error".to_owned(), atomos_error::said(error))],
    }
}

/// The ID map `map` of proc(5) as `read`, as [`inside`] says it; the error,
/// where it could not be read.
fn ids(map: &str, read: &Result<String, std::io::Error>) -> String {
    match read {
        Ok(read) => inside(map, read),
        Err(error) => format!("error: {}", atomos_error::said(error)),
    }
}

/// The parts `read` gave, each its name and its value, or the one part
/// `error` saying why it could not be read.
fn listed<E: std::error::Error>(read: Result<Vec<(String, Vec<u8>)>, E>) -> Vec<(String, Vec<u8>)> {
    read.unwrap_or_else(|error| vec![("error".to_owned(), atomos_error::said(&error).into_bytes())])
}

/// The bytes of the file at `path`, or its error said.
fn read_or_said(path: &Path) -> Vec<u8> {
    std::fs::read(path)
        .unwrap_or_else(|error| format!("error: {}", atomos_error::said(&error)).into_bytes())
}

/// `result` said: its value, or its error.
fn said<T: std::fmt::Display>(result: Result<T, atomos_syscall_process::Errno>) -> String {
    result.map_or_else(
        |error| format!("error: {}", atomos_error::said(&error)),
        |value| value.to_string(),
    )
}

/// The SHA-256 of `filter`'s instructions, each its four fields as the
/// kernel reads them, little-endian.
fn filtered(filter: &[atomos_syscall::seccomp::Instruction]) -> [u8; 32] {
    let mut bytes = Vec::with_capacity(filter.len() * 8);
    for instruction in filter {
        let (code, jump_if_true, jump_if_false, constant) = instruction.parts();
        bytes.extend_from_slice(&code.to_le_bytes());
        bytes.push(jump_if_true);
        bytes.push(jump_if_false);
        bytes.extend_from_slice(&constant.to_le_bytes());
    }
    atomos_cryptography::digest::content(&bytes)
}

/// The mount table, each mount by where it is mounted: its file system's
/// type and the mount's own options (`atomos_mounts`) -- never its ID, its
/// device's numbers, its root, its source or its file system's options,
/// which number and name what the build machine has (a tmpfs's `uid=` is
/// the builder's own ID outside) and say nothing of what a build sees
/// there; and of the root, a bind of the build machine's directory, its
/// options alone, never the build machine's file system. Sorted by where
/// they are mounted.
pub(super) fn mounts(table: &[atomos_mounts::Mount]) -> Vec<(String, String)> {
    let mut mounts: Vec<(String, String)> = table
        .iter()
        .map(|mount| {
            let options = mount.options.join(",");
            let said = if mount.point == Path::new("/") {
                options
            } else {
                format!("{} {options}", mount.kind)
            };
            (mount.point.display().to_string(), said)
        })
        .collect();
    mounts.sort();
    mounts
}

/// An ID map of proc(5) as the namespace sees it: each line's ID inside
/// and its count, never the ID outside, which is the person building's
/// own and says nothing of what a build sees. `setgroups` as it is.
pub(super) fn inside(map: &str, read: &str) -> String {
    if map == "setgroups" {
        return read.trim().to_owned();
    }
    read.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            Some(format!("{} {}", fields.first()?, fields.get(2)?))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// What `statvfs(3)` says of the file system at `place`: its block's size
/// and its flags -- never how full it is, which a run changes, nor its
/// blocks, which are the bound of the step's room (Q-308, `room`), step
/// data its key holds.
fn statfs(place: &Path) -> String {
    match atomos_syscall::fs::statvfs(place) {
        Ok(found) => format!(
            "blocks of {} bytes, flags {:?}",
            found.f_frsize, found.f_flag
        ),
        Err(error) => format!("error: {}", atomos_error::said(&error)),
    }
}

/// The entries of `dev`, each by its path: its kind, its mode and, for a
/// device, its numbers -- a directory by itself, never its entries
/// (`/dev/pts`' and `/dev/shm`'s, which programs fill as they run). What
/// could not be read is said as its error, the directory's by `dev`'s own
/// path, an entry's by the entry's.
fn devices(dev: &Path) -> Vec<(String, String)> {
    let entries = match std::fs::read_dir(dev) {
        Ok(entries) => entries,
        Err(failed) => return vec![unread(dev, &failed)],
    };
    let mut found: Vec<(String, String)> = entries
        .map(|entry| device(entry.map(|entry| entry.path()), dev))
        .collect();
    found.sort();
    found
}

/// What could not be read at `path`, said as its error.
fn unread(path: &Path, error: &std::io::Error) -> (String, String) {
    (
        path.display().to_string(),
        format!("error: {}", atomos_error::said(error)),
    )
}

/// An entry of `dev`, by its path: its kind, its mode and, for a device,
/// its numbers ([`devices`]); an entry that could not be read is said by
/// `dev`'s path, one whose kind could not be read by its own.
fn device(entry: Result<std::path::PathBuf, std::io::Error>, dev: &Path) -> (String, String) {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    let path = match entry {
        Ok(path) => path,
        Err(failed) => return unread(dev, &failed),
    };
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(failed) => return unread(&path, &failed),
    };
    let kind = metadata.file_type();
    let what = if kind.is_char_device() {
        let device = metadata.rdev();
        format!(
            "character {}:{}",
            atomos_syscall::fs::major(device),
            atomos_syscall::fs::minor(device)
        )
    } else if kind.is_symlink() {
        format!(
            "link to {}",
            std::fs::read_link(&path).map_or_default(|target| target.display().to_string())
        )
    } else if kind.is_dir() {
        "directory".to_owned()
    } else {
        "file".to_owned()
    };
    (
        path.display().to_string(),
        format!("{what}, mode {:o}", metadata.mode() & 0o7777),
    )
}

impl super::Sandbox {
    /// What a recipe's build sees in this sandbox, described by a build of
    /// `root` that runs nothing (roadmap M24.72): the environment's
    /// description, worked out before any recipe is built, and held by
    /// every build after it ([`Self::described`]). Its digest is to go into
    /// every key a recipe's result is kept under; no caller outside the
    /// tests asks for it until then (M24.72's waits).
    ///
    /// # Errors
    ///
    /// As [`Self::build`].
    pub fn describe(&self, root: &atomos_modulekit::rootfs::Rootfs) -> Result<Description, Error> {
        let recipe = atomos_modulekit::facility::Recipe {
            root,
            sources: &[],
            declared: &std::collections::BTreeMap::new(),
        };
        let nothing = (&std::collections::BTreeMap::new(), super::NOTHING);
        let (_, described) = self.built(&recipe, &[], nothing)?;
        Ok(described)
    }

    /// What a plan's steps see in this sandbox, described by a plan of
    /// `root` that runs no step, in the shape every plan of the line runs
    /// in (`Shape::Realise`): the environment's description whose digest
    /// every key of the line holds, so that the key holds what the steps
    /// read (the coordinator's ruling of 2026-12-30 23:13 on linegrounds'
    /// review, 1), and held by every plan after it ([`Self::realise`]).
    ///
    /// # Errors
    ///
    /// As [`Self::realise`].
    pub fn describe_plans(
        &self,
        root: &atomos_modulekit::rootfs::Rootfs,
        pool: &crate::jobs::Pool,
    ) -> Result<Description, Error> {
        let nothing = atomos_recipe::plan::Plan {
            environment: Vec::new(),
            steps: Vec::new(),
            outputs: atomos_recipe::outputs::Outputs::default(),
            effective: None,
        };
        self.realised_and_described(&super::Realisation {
            recipe: "the environment, described",
            root,
            plan: &nothing,
            release: None,
            releases: &[],
            certificate: None,
            crates: &[],
            laid: &[],
            pool,
        })
        .and_then(|(_, now)| held_to(&mut self.lock_described().plans, now))
    }

    /// The description of what a recipe's build sees in this sandbox, as
    /// its first build wrote it; none before a recipe was built.
    #[must_use]
    pub fn described(&self) -> Option<Description> {
        self.lock_described().recipes.clone()
    }

    /// The description the build that just ended wrote, kept where it is
    /// the first, and held to the first where it is not: what a build sees
    /// is the sandbox's, and the same for every build of it.
    pub(super) fn note_the_description(&self) -> Result<Description, Error> {
        let now = written_at(&self.work.join(super::hermetic::DESCRIPTION))?;
        held_to(&mut self.lock_described().recipes, now)
    }

    /// The descriptions kept, locked.
    fn lock_described(&self) -> std::sync::MutexGuard<'_, Described> {
        self.described
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// What a sandbox's builds saw, as the first of each shape described it.
#[derive(Debug, Default)]
pub(super) struct Described {
    /// A recipe's build's (`Shape::Recipe`).
    recipes: Option<Description>,
    /// A plan's steps' (`Shape::Realise`), as a plan of no step and no
    /// place of its own describes them ([`super::Sandbox::describe_plans`]).
    plans: Option<Description>,
}

/// The description a build wrote at `path`, read and taken away.
pub(super) fn written_at(path: &Path) -> Result<Description, Error> {
    let record = std::fs::read(path).map_err(|source| Error::Io {
        path: path.display().to_string(),
        source,
    })?;
    let _ = std::fs::remove_file(path);
    Ok(Description::of(record))
}

/// `now` kept as the first description where there is none in `kept`, and
/// held to it where there is: the same, or refused, naming the first
/// difference.
fn held_to(kept: &mut Option<Description>, now: Description) -> Result<Description, Error> {
    match kept.as_ref() {
        None => Ok(kept.insert(now).clone()),
        Some(first) if *first == now => Ok(now),
        Some(first) => Err(Error::Unavailable {
            why: format!(
                "what a build sees changed in this sandbox between two builds: {}",
                first_difference(&first.record, &now.record)
            ),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Description, devices, first_difference, ids, inside, limits, mounts, settings, status,
    };

    /// Verifies: acts-r9's addendum of 2026-12-30 07:42 (the /proc/sys
    /// values a build reads, masked). Technique: breaker -- one setting the
    /// description reads and the sandbox does not show is one shown again as
    /// the machine's own, which moves the key between machines. Oracle:
    /// the two lists: every setting the description reads, the sandbox
    /// shows, and reads through [`settings`] at its place.
    #[test]
    fn every_setting_the_description_reads_is_one_the_sandbox_shows() {
        let shown: Vec<&str> = (super::super::hermetic::SETTINGS.iter())
            .map(|(place, _)| *place)
            .collect();
        let laid = super::super::hermetic::files();
        let read = settings(|path| {
            let place = path.to_string_lossy();
            (laid.iter())
                .find(|(at, _)| Some(*at) == place.strip_prefix('/'))
                .map_or_else(|| b"shown again".to_vec(), |(_, value)| value.clone())
        });
        for (setting, value) in &read {
            assert!(
                shown.contains(&format!("proc/sys/{setting}").as_str()),
                "{setting} is read and not shown"
            );
            assert_ne!(value, b"shown again", "{setting}");
        }
        assert_eq!(read.len(), shown.len());
    }

    /// Verifies: REQ-BUILD-724. Technique: partition -- a line
    /// changed, a line added, and none. Oracle: the two records themselves.
    #[test]
    fn a_change_of_what_a_build_sees_is_said_by_its_first_line() {
        let first = b"uname\trelease\t\"6.12.0\"\nlimit\tstack\t\"8\"\n";
        let changed = b"uname\trelease\t\"6.18.1\"\nlimit\tstack\t\"8\"\n";
        assert_eq!(
            first_difference(first, changed),
            "uname release \"6.18.1\" where it was uname release \"6.12.0\""
        );
        let longer = [&first[..], b"limit\tfiles\t\"1\"\n"].concat();
        assert_eq!(
            first_difference(first, &longer),
            "limit files \"1\" where it was nothing"
        );
        assert_eq!(
            first_difference(first, first),
            "nothing where it was nothing"
        );
    }

    /// Verifies: REQ-BUILD-724. Technique: partition -- two builders'
    /// mount tables that differ only by what numbers and names the build
    /// machine's mounts (IDs, devices, roots, sources, a tmpfs's owner
    /// outside, the root's file system), and one that differs by a mount's
    /// own option. Oracle: `proc_pid_mountinfo(5)`: those fields say where
    /// on the build machine, the type and the mount's options what a build
    /// sees.
    #[test]
    fn a_mount_is_described_by_what_a_build_sees_of_it() {
        let table = |text: &str| atomos_mounts::read(text.as_bytes()).expect("a table");
        let here = "35 1 98:0 /srv/work/a/root / ro,nosuid,nodev - ext4 /dev/sda1 rw\n\
                    36 35 0:40 / /build rw,nosuid - tmpfs tmpfs rw,size=1k,uid=1000,gid=1000\n\
                    37 36 0:5 / /proc rw - proc proc rw\n";
        let there = "71 1 0:31 /home/b/root / ro,nosuid,nodev - btrfs /dev/nvme0n1p2 rw,ssd\n\
                     72 71 0:44 / /build rw,nosuid - tmpfs none rw,size=1k,uid=60027,gid=60027\n\
                     73 72 0:9 / /proc rw - proc proc rw\n";
        assert_eq!(mounts(&table(here)), mounts(&table(there)));
        assert_eq!(
            mounts(&table(here)),
            [
                ("/".to_owned(), "ro,nosuid,nodev".to_owned()),
                ("/build".to_owned(), "tmpfs rw,nosuid".to_owned()),
                ("/proc".to_owned(), "proc rw".to_owned()),
            ]
        );
        let writable = here.replace("/build rw,nosuid", "/build rw");
        assert_ne!(mounts(&table(here)), mounts(&table(&writable)));
    }

    /// Verifies: REQ-BUILD-724. Technique: partition of two builders'
    /// ID maps. Oracle: `user_namespaces(7)`'s `uid_map`: inside, outside,
    /// count -- the inside and the count are the namespace's.
    #[test]
    fn an_id_map_is_described_by_the_namespace_s_side() {
        assert_eq!(
            inside("uid_map", "         0       1000          1\n"),
            "0 1"
        );
        assert_eq!(
            inside("uid_map", "0 1000 1\n"),
            inside("gid_map", "0 60027 1\n")
        );
        assert_eq!(inside("setgroups", "deny\n"), "deny");
    }

    /// Verifies: REQ-BUILD-724. Technique: scenario. Oracle: the empty
    /// message's SHA-256 (FIPS 180-4), a value no FIPS prints.
    #[test]
    fn a_description_s_digest_is_the_sha_256_of_its_record() {
        assert_eq!(
            atomos_hexadecimal::encode(Description::of(Vec::new()).digest),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    /// Verifies: REQ-BUILD-724. Technique: partition -- the same view
    /// read twice, and the view with one fixed variable or one instruction
    /// of the filter changed. Oracle: the description is read, not written:
    /// what does not change leaves it, what changes moves its digest. Read
    /// here, outside a sandbox, the rest is the build machine's -- procfs's
    /// files, whose load and time move by themselves, and its mounts and
    /// devices, which another program on it changes: only the parts the
    /// sandbox gives, the environment and the filter, are compared, and the
    /// sandbox's own test makes the comparison whole
    /// (`every_build_sees_the_one_described_machine`).
    #[test]
    fn a_changed_view_changes_the_digest_and_an_unchanged_one_does_not() {
        use std::ffi::OsString;

        use atomos_syscall::seccomp::{Action, Instruction};

        let described = |fixed: &[(OsString, OsString)], filter: &[Instruction]| {
            let record = super::describe((fixed, &[]), filter);
            let kept: Vec<u8> = String::from_utf8_lossy(&record)
                .lines()
                .filter(|line| {
                    ["environment\t", "default\t", "filter\t"]
                        .iter()
                        .any(|given| line.starts_with(given))
                })
                .flat_map(|line| format!("{line}\n").into_bytes())
                .collect();
            Description::of(kept)
        };
        let fixed: Vec<(OsString, OsString)> = vec![("TZ".into(), "UTC".into())];
        let filter = [Instruction::give(Action::Allow)];
        let first = described(&fixed, &filter);
        assert_eq!(described(&fixed, &filter), first);
        let zoned: Vec<(OsString, OsString)> = vec![("TZ".into(), "Europe/Berlin".into())];
        let other = described(&zoned, &filter);
        assert_ne!(other.digest, first.digest);
        assert_eq!(
            first_difference(&first.record, &other.record),
            "environment TZ \"Europe/Berlin\" where it was environment TZ \"UTC\""
        );
        let killing = [Instruction::give(Action::KillProcess)];
        assert_ne!(described(&fixed, &killing).digest, first.digest);
    }

    /// Verifies: REQ-BUILD-724. Technique: fault-injection -- each of
    /// proc(5)'s `limits`, `status`, an ID map and `/dev` unreadable, a
    /// field of `status` this kernel lacks, and each read.
    /// Oracle: the record's own rule: a part that could not be read is
    /// said as its error, never left empty, which a machine that hides it
    /// would share with one that has none of it.
    #[test]
    fn a_part_that_could_not_be_read_is_said_as_its_error() {
        let refused = || -> Result<String, std::io::Error> {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        };
        let said = atomos_error::said(&std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert_eq!(limits(&refused()), [("error".to_owned(), said.clone())]);
        assert_eq!(status(&refused()), [("error".to_owned(), said.clone())]);
        assert_eq!(ids("uid_map", &refused()), format!("error: {said}"));
        let read = "Limit                     Soft Limit           Hard Limit           Units     \n\
                    Max cpu time              unlimited            unlimited            seconds   \n\
                    Max stack size            8388608              unlimited            bytes     \n";
        assert_eq!(
            limits(&Ok(read.to_owned())),
            [(
                "Max stack size".to_owned(),
                "8388608              unlimited            bytes".to_owned()
            )]
        );
        assert_eq!(ids("uid_map", &Ok("0 1000 1\n".to_owned())), "0 1");
        let read = status(&Ok("Umask:\t0022\n".to_owned()));
        assert_eq!(read[0], ("Umask".to_owned(), "0022".to_owned()));
        assert_eq!(read[1], ("NoNewPrivs".to_owned(), "absent".to_owned()));
        let missing = std::path::Path::new("/proc/self/no such directory");
        let no_entry = std::io::Error::from_raw_os_error(2);
        assert_eq!(
            devices(missing),
            [(
                missing.display().to_string(),
                format!("error: {}", atomos_error::said(&no_entry))
            )]
        );
        // An entry that could not be read, by the directory's path; one
        // whose kind could not be read, by its own.
        let dev = std::path::Path::new("/dev");
        assert_eq!(
            super::device(Err(std::io::Error::from_raw_os_error(2)), dev),
            (
                "/dev".to_owned(),
                format!("error: {}", atomos_error::said(&no_entry))
            )
        );
        assert_eq!(
            super::device(Ok(missing.to_path_buf()), dev),
            (
                missing.display().to_string(),
                format!("error: {}", atomos_error::said(&no_entry))
            )
        );
        // The kernel's names and the mount table, unread; a number unread.
        let unnamed: Result<Vec<(String, Vec<u8>)>, std::io::Error> = Err(no_entry);
        let said_no_entry = atomos_error::said(&std::io::Error::from_raw_os_error(2));
        assert_eq!(
            super::listed(unnamed),
            [("error".to_owned(), said_no_entry.into_bytes())]
        );
        let counted: Result<u64, atomos_syscall_process::Errno> =
            Err(atomos_syscall_process::Errno::PERM);
        assert!(super::said(counted).starts_with("error: "));
    }

    /// Verifies: REQ-BUILD-724. Technique: state-transition -- no
    /// description, the first, the same again, another, and none written.
    /// Oracle: the sandbox's own rule: the first is kept, the same holds,
    /// another is refused naming its first difference, and a build that
    /// wrote none is refused naming where it was to be.
    #[test]
    fn the_first_description_is_kept_and_every_later_one_held_to_it() {
        let first = Description::of(b"uname\tnode\t\"localhost\"\n".to_vec());
        let other = Description::of(b"uname\tnode\t\"elsewhere\"\n".to_vec());
        let mut kept = None;
        assert_eq!(
            super::held_to(&mut kept, first.clone()).expect("kept"),
            first
        );
        assert_eq!(kept.as_ref(), Some(&first));
        assert_eq!(
            super::held_to(&mut kept, first.clone()).expect("the same"),
            first
        );
        let refused = super::held_to(&mut kept, other).expect_err("another");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("changed in this sandbox between two builds"),
            "{said}"
        );
        assert_eq!(kept, Some(first));
        let directory = tempfile::tempdir().expect("a directory");
        let missing = directory.path().join("described");
        let unwritten = super::written_at(&missing).expect_err("none written");
        assert!(
            atomos_error::said(&unwritten).contains(&missing.display().to_string()),
            "{}",
            atomos_error::said(&unwritten)
        );
        std::fs::write(&missing, b"x").expect("written");
        assert_eq!(
            super::written_at(&missing).expect("read"),
            Description::of(b"x".to_vec())
        );
        assert!(!missing.exists(), "taken away once read");
    }

    /// Verifies: REQ-BUILD-724. Technique: scenario. Oracle: the parts the
    /// sandbox cannot fix and a build sees: the security modules' context
    /// of the process (proc(5)'s `attr/current`, `AppArmor`'s own) and the
    /// kernel's settings of memory's layout and of links, each a line by
    /// its name whether it reads or not.
    #[test]
    fn the_record_names_the_security_modules_and_the_kernel_s_settings() {
        let record = String::from_utf8_lossy(&super::describe((&[], &[]), &[])).into_owned();
        for named in [
            "security\tcurrent\t",
            "security\texec\t",
            "security\tapparmor\t",
            "security\tapparmor exec\t",
            "setting\tkernel/randomize_va_space\t",
            "setting\tvm/mmap_rnd_bits\t",
            "setting\tvm/mmap_rnd_compat_bits\t",
            "setting\tfs/protected_fifos\t",
            "setting\tfs/protected_hardlinks\t",
            "setting\tfs/protected_regular\t",
            "setting\tfs/protected_symlinks\t",
        ] {
            assert!(
                record.lines().any(|line| line.starts_with(named)),
                "{named}:\n{record}"
            );
        }
    }
}
