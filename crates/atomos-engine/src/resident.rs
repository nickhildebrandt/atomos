// SPDX-License-Identifier: Apache-2.0

//! The files the way to sleep and back reads, derived from the finished
//! image and listed for `atomos-resident` to hold in memory (decision
//! 0400).
//!
//! The way is systemd's: logind hears the lid and tells the system bus,
//! PID 1 starts the sleep's units -- each process it starts begins as its
//! executor, `systemd-executor` -- and `systemd-sleep` runs the sleep's
//! hooks, asks PID 1 to freeze the person's slice and writes the sleep to
//! the kernel; on the wake the same processes go on. What it reads is
//! derived here from the image's own files, never written by hand:
//!
//! - **the programs**: PID 1, its executor and the login manager by the
//!   paths systemd fixes; the system bus's daemon, every program the
//!   sleep's units start and the units they want or require -- by the links
//!   of their `.wants/` and `.requires/` directories and by `Wants=`,
//!   `Requires=` and `BindsTo=` in a unit or its drop-ins --, every program
//!   of a unit that takes logind's delay lock ([`list::DELAYING`]: logind
//!   waits for it) with every plugin of its plugin directories, and every
//!   hook in the sleep's hook directories, by what the image says -- the
//!   units' `Exec` lines, a script's `#!` line for its interpreter and,
//!   where that is `env`, the program `env` finds (the one reader of both,
//!   the crate's `edges::Shebang`). What a hook script runs is not derived: its interpreter
//!   alone is held;
//! - **what they load**: each program's loader and libraries, by the one
//!   reader of ELF files and its search, as the loader searches
//!   ([`atomos_elf::closure`]);
//! - **what they read**: the units of the sleep's targets and services with
//!   their drop-ins, the sleep's configuration with its drop-ins, and the
//!   loader's cache.
//!
//! A new library, a hook or a unit a package adds is in the list of the
//! next build by construction. The list is held to [`list::BOUND`] in
//! bytes, the bound the program's unit sets the kernel to hold it to: a
//! larger one is refused by the build, its largest files named. The QEMU
//! test `the_way_to_sleep_and_back_reads_no_disk` proves the list against
//! what the way reads.

use std::collections::BTreeSet;

use atomos_modulekit::rootfs::{Rootfs, Unresolvable};
use atomos_resident_interface::list;

use crate::deliver;
use crate::edges::{Shebang, searched};
use crate::units::{self, SEARCHED};

/// The page the kernel locks memory in, on every machine atomos runs on
/// (x86-64).
const PAGE: u64 = 4096;

/// PID 1, its executor and the login manager, where systemd puts them.
const SYSTEMD: [&str; 3] = [
    "usr/lib/systemd/systemd",
    "usr/lib/systemd/systemd-executor",
    "usr/lib/systemd/systemd-logind",
];

/// The service that runs the system bus's daemon.
const BUS: &str = "dbus.service";

/// The units the way to sleep starts or reads: the targets logind starts
/// and the service that sleeps (systemd.special(7), systemd-suspend.service(8)).
const UNITS: [&str; 3] = ["sleep.target", "suspend.target", "systemd-suspend.service"];

/// The settings of a unit's `[Unit]` section by which PID 1 starts other
/// units with it (systemd.unit(5)): what it wants, requires, and is bound
/// to -- a requirement that also stops it with the other.
const DEPENDENCIES: [&str; 3] = ["Wants", "Requires", "BindsTo"];

/// How an ELF file begins.
const ELF: &[u8] = b"\x7fELF";

/// Where `systemd-sleep` finds its hooks (systemd-suspend.service(8)).
const HOOKS: [&str; 2] = ["usr/lib/systemd/system-sleep/", "etc/systemd/system-sleep/"];

/// The sleep's configuration and where its drop-ins are (systemd-sleep.conf(5)).
const CONFIGURATION: &str = "etc/systemd/sleep.conf";

/// The directories of the sleep configuration's drop-ins.
const CONFIGURATION_DROP_INS: [&str; 2] =
    ["usr/lib/systemd/sleep.conf.d/", "etc/systemd/sleep.conf.d/"];

/// The loader's cache, which every program the way starts reads first.
const LOADER_CACHE: &str = "etc/ld.so.cache";

/// What the way reads: each file once, by where it really is, and their
/// bytes together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Each file, absolute, in byte order.
    pub paths: Vec<String>,
    /// Their bytes together, each file in whole pages: what the kernel
    /// charges their locks to `RLIMIT_MEMLOCK`.
    pub bytes: u64,
}

/// Why the way's files could not be listed.
#[derive(Debug, thiserror::Error)]
pub enum Unlisted {
    /// A program of the way is not in the image.
    #[error("{0}, which the way to sleep runs, is not in the image")]
    Missing(String),
    /// A program of the way cannot be started from what the image holds.
    #[error("{program}, which the way to sleep runs, cannot be started from the image")]
    Unloadable {
        /// The program.
        program: String,
        /// What the loader would not find.
        #[source]
        why: atomos_elf::Unmet,
    },
    /// A path the way reads goes round the image's links.
    #[error("{path}, which the way to sleep reads, goes round the image's links")]
    Unresolvable {
        /// The path.
        path: String,
        /// Where the walk went round.
        #[source]
        why: Unresolvable,
    },
    /// The files are more than the bound the program is held to.
    #[error(
        "the way to sleep and back reads {bytes} bytes, more than the {bound} atomos-resident may \
         hold; the largest: {largest}"
    )]
    Unbounded {
        /// The bytes of the files together, each in whole pages.
        bytes: u64,
        /// The bound.
        bound: u64,
        /// The three largest files, with their sizes.
        largest: String,
    },
    /// The list could not be laid in the image.
    #[error(
        "the list of the way to sleep's files could not be laid at {}",
        list::PATH
    )]
    Laid(#[source] Box<atomos_modulekit::rootfs::Error>),
}

/// What the way to sleep and back reads in `rootfs`, held to [`list::BOUND`].
///
/// # Errors
///
/// [`Unlisted`].
pub fn listed(rootfs: &Rootfs) -> Result<Listed, Unlisted> {
    listed_within(rootfs, list::BOUND)
}

/// [`laid`] where the image carries the program that holds it --
/// `atomos-resident`, which the sleep module lays on every machine that may
/// sleep --, said in the build's log; nothing where it carries none.
///
/// # Errors
///
/// [`Unlisted`].
pub fn laid_for_its_holder(rootfs: &mut Rootfs) -> Result<(), Unlisted> {
    let holder = atomos_programs::RESIDENT.path.trim_start_matches('/');
    if rootfs.entries().contains_key(holder) {
        let listed = laid(rootfs)?;
        tracing::info!(
            files = listed.paths.len(),
            bytes = listed.bytes,
            "the way to sleep and back: {} files, {} KiB, held in memory",
            listed.paths.len(),
            listed.bytes / 1024
        );
    }
    Ok(())
}

/// [`listed`], held to `bound` bytes.
fn listed_within(rootfs: &Rootfs, bound: u64) -> Result<Listed, Unlisted> {
    let (programs, mut files) = started_and_read(rootfs)?;
    loaded(rootfs, programs, &mut files)?;
    sized(rootfs, files, bound)
}

/// The programs the way starts, by their paths in the image, and the files
/// it reads besides their own: the units, the sleep's configuration and the
/// loader's cache.
fn started_and_read(rootfs: &Rootfs) -> Result<(Vec<String>, BTreeSet<String>), Unlisted> {
    let entries = rootfs.entries();
    let mut files: BTreeSet<String> = BTreeSet::new();
    let mut programs: Vec<String> = SYSTEMD.iter().map(|&path| path.to_owned()).collect();
    // The programs a unit's files start, by the one reader of `Exec` lines
    // ([`crate::edges::started`]); one the image lacks is named.
    let started = |files: &[(String, &[u8])]| -> Result<Vec<String>, Unlisted> {
        let mut out = Vec::new();
        for (path, contents) in files {
            let text = String::from_utf8_lossy(contents);
            for one in crate::edges::started(rootfs, path, &text).0 {
                out.push(one.found.ok_or(Unlisted::Missing(one.program))?);
            }
        }
        Ok(out)
    };
    programs.extend(started(&unit_files(rootfs, BUS)?)?);
    // The sleep's own units and every unit they want or require, as PID 1
    // follows them: by the links of their `.wants/` and `.requires/`
    // directories, and by `Wants=`, `Requires=` and `BindsTo=` written in a
    // unit or its drop-ins.
    let mut named: BTreeSet<String> = BTreeSet::new();
    let mut waiting: Vec<String> = UNITS.iter().map(|&name| name.to_owned()).collect();
    while let Some(name) = waiting.pop() {
        if !named.insert(name.clone()) {
            continue;
        }
        let own = unit_files(rootfs, &name)?;
        let texts: Vec<(&str, String)> = own
            .iter()
            .map(|(path, bytes)| (path.as_str(), String::from_utf8_lossy(bytes).into_owned()))
            .collect();
        let texts: Vec<(&str, &str)> = texts
            .iter()
            .map(|(path, text)| (*path, text.as_str()))
            .collect();
        let section = units::unit_section(&texts);
        waiting.extend(DEPENDENCIES.iter().flat_map(|key| section.added(key)));
        for kind in ["wants", "requires"] {
            for directory in [units::WRITTEN, units::SHIPPED] {
                let prefix = format!("{directory}{name}.{kind}/");
                waiting.extend(
                    entries
                        .range(prefix.clone()..)
                        .map_while(|(path, _)| path.strip_prefix(&prefix))
                        .filter(|wanted| !wanted.contains('/'))
                        .map(str::to_owned),
                );
            }
        }
        programs.extend(started(&own)?);
        files.extend(own.into_iter().map(|(at, _)| at));
    }
    // The programs logind waits for (their delay locks), where the image
    // carries their units, and every plugin they load from their plugin
    // directories.
    for delaying in &list::DELAYING {
        let own = unit_files(rootfs, delaying.unit)?;
        if own.is_empty() {
            continue;
        }
        programs.extend(started(&own)?);
        files.extend(own.into_iter().map(|(at, _)| at));
        for directory in delaying.plugins {
            let prefix = format!("{}/", directory.trim_start_matches('/'));
            for (path, _) in entries.range(prefix.clone()..) {
                if !path.starts_with(&prefix) {
                    break;
                }
                if let Some((at, bytes)) = followed(rootfs, path)?
                    && bytes.starts_with(ELF)
                {
                    programs.push(at);
                }
            }
        }
    }
    for directory in HOOKS {
        for (path, _) in entries.range(directory.to_owned()..) {
            let Some(own) = path.strip_prefix(directory) else {
                break;
            };
            if own.contains('/') {
                continue;
            }
            if let Some((at, _)) = followed(rootfs, path)? {
                programs.push(at);
            }
        }
    }
    for path in std::iter::once(CONFIGURATION.to_owned())
        .chain(
            drop_ins(rootfs, &CONFIGURATION_DROP_INS)?
                .into_iter()
                .map(|(at, _)| at),
        )
        .chain(std::iter::once(LOADER_CACHE.to_owned()))
    {
        files.extend(followed(rootfs, &path)?.map(|(at, _)| at));
    }
    Ok((programs, files))
}

/// Each of `programs` added to `files`, with what it loads: a script's own
/// file is read, and its interpreter -- by the one reader of `#!` lines,
/// [`Shebang`] -- loads, and the program `env` finds where that is `env`;
/// a program or a plugin loads its libraries.
fn loaded(
    rootfs: &Rootfs,
    programs: Vec<String>,
    files: &mut BTreeSet<String>,
) -> Result<(), Unlisted> {
    let mut waiting = programs;
    waiting.reverse();
    while let Some(program) = waiting.pop() {
        let program = program.trim_start_matches('/').to_owned();
        let Some((at, bytes)) = followed(rootfs, &program)? else {
            return Err(Unlisted::Missing(format!("/{program}")));
        };
        if !files.insert(at.clone()) {
            continue;
        }
        if let Some(shebang) = Shebang::of(bytes) {
            if let Some(through) = shebang.through_env() {
                waiting.push(
                    searched(rootfs, through, SEARCHED)
                        .ok_or_else(|| Unlisted::Missing(through.to_owned()))?,
                );
            }
            waiting.push(shebang.interpreter);
        } else if bytes.starts_with(ELF) {
            for (library, content) in
                deliver::needed(rootfs, &format!("/{at}"), bytes).map_err(|unmet| match unmet {
                    deliver::Unmet::Loader(why) => Unlisted::Unloadable {
                        program: format!("/{program}"),
                        why,
                    },
                    deliver::Unmet::Unresolvable(why) => Unlisted::Unresolvable {
                        path: format!("/{program}"),
                        why,
                    },
                })?
            {
                if matches!(content, atomos_image::initramfs::Content::File(_)) {
                    files.insert(library.trim_start_matches('/').to_owned());
                }
            }
        }
    }
    Ok(())
}

/// `files` with their sizes, held to `bound` bytes together -- each file
/// in whole pages, as the kernel charges a lock to `RLIMIT_MEMLOCK`.
fn sized(rootfs: &Rootfs, files: BTreeSet<String>, bound: u64) -> Result<Listed, Unlisted> {
    let mut sized: Vec<(String, u64)> = Vec::new();
    for path in files {
        let bytes = followed(rootfs, &path)?.map_or(0, |(_, bytes)| {
            u64::try_from(bytes.len()).unwrap_or(u64::MAX)
        });
        sized.push((format!("/{path}"), bytes));
    }
    let bytes = sized
        .iter()
        .map(|(_, bytes)| bytes.div_ceil(PAGE) * PAGE)
        .sum();
    if bytes > bound {
        let mut largest = sized.clone();
        largest.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        return Err(Unlisted::Unbounded {
            bytes,
            bound,
            largest: largest
                .iter()
                .take(3)
                .map(|(path, bytes)| format!("{path} ({bytes} bytes)"))
                .collect::<Vec<_>>()
                .join(", "),
        });
    }
    Ok(Listed {
        paths: sized.into_iter().map(|(path, _)| path).collect(),
        bytes,
    })
}

/// The list of what the way to sleep and back reads laid in `rootfs`, at
/// [`list::PATH`], where the machine may sleep; what it holds.
///
/// # Errors
///
/// [`Unlisted`].
pub fn laid(rootfs: &mut Rootfs) -> Result<Listed, Unlisted> {
    let listed = listed(rootfs)?;
    let text = list::written(
        &[
            "Written by atomos: every file the way to sleep and back reads, derived from",
            "this image's own files (decision 0400); atomos-resident holds each in memory.",
        ],
        &listed.paths,
    );
    rootfs
        .write(list::PATH, text.as_bytes(), 0o644)
        .map_err(Box::new)
        .map_err(Unlisted::Laid)?;
    Ok(listed)
}

/// The file at `path` of `rootfs`, a path relative to its root, every link
/// on the way followed by the one walk ([`deliver::file`]): where it really
/// is and its bytes, or none where the path names no file.
fn followed<'a>(rootfs: &'a Rootfs, path: &str) -> Result<Option<(String, &'a [u8])>, Unlisted> {
    deliver::file(rootfs, &format!("/{}", path.trim_start_matches('/')))
        .map(|found| found.map(|(resolved, bytes)| (resolved.key, bytes)))
        .map_err(|why| Unlisted::Unresolvable {
            path: format!("/{}", path.trim_start_matches('/')),
            why,
        })
}

/// The unit `name`'s files in `rootfs` as systemd reads them: its own, the
/// machine's and a package's, and each of their drop-ins -- each by where
/// it really is, with its bytes.
fn unit_files<'a>(rootfs: &'a Rootfs, name: &str) -> Result<Vec<(String, &'a [u8])>, Unlisted> {
    let mut out = Vec::new();
    for directory in [units::WRITTEN, units::SHIPPED] {
        let path = format!("{directory}{name}");
        out.extend(followed(rootfs, &path)?);
    }
    let directories: Vec<String> = [units::WRITTEN, units::SHIPPED]
        .iter()
        .map(|directory| format!("{directory}{name}.d/"))
        .collect();
    let directories: Vec<&str> = directories.iter().map(String::as_str).collect();
    out.extend(drop_ins(rootfs, &directories)?);
    Ok(out)
}

/// The `.conf` files directly in each of `directories` of `rootfs`, each
/// by where it really is, with its bytes: one masked, a link to
/// `/dev/null`, names no file of the image and is none.
fn drop_ins<'a>(
    rootfs: &'a Rootfs,
    directories: &[&str],
) -> Result<Vec<(String, &'a [u8])>, Unlisted> {
    let entries = rootfs.entries();
    let mut out = Vec::new();
    for &directory in directories {
        for (path, _) in entries.range(directory.to_owned()..) {
            let Some(own) = path.strip_prefix(directory) else {
                break;
            };
            if !own.contains('/')
                && std::path::Path::new(own)
                    .extension()
                    .is_some_and(|extension| extension == "conf")
            {
                out.extend(followed(rootfs, path)?);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::{Entry, Rootfs};
    use atomos_testkit::elf::Builder;

    use super::{Listed, Unlisted, laid, laid_for_its_holder, listed, listed_within};

    /// `DT_NEEDED`, `DT_SONAME` and `DT_RUNPATH`.
    const NEEDED: u64 = 1;
    const SONAME: u64 = 14;
    const RUNPATH: u64 = 29;

    /// Where Debian keeps systemd's own libraries, which its programs find
    /// by their run path.
    const SYSTEMD_LIBRARIES: &str = "/usr/lib/x86_64-linux-gnu/systemd";

    /// A program that needs `libraries`, searched for also in `runpath`.
    fn program(libraries: &[&str], runpath: Option<&str>) -> Vec<u8> {
        let mut program = Builder::new();
        program.interpreter("/lib64/ld-linux-x86-64.so.2");
        for library in libraries {
            program.named(NEEDED, library);
        }
        if let Some(runpath) = runpath {
            program.named(RUNPATH, runpath);
        }
        program.bytes()
    }

    /// A library called `name` that needs `libraries`.
    fn library(name: &str, libraries: &[&str]) -> Vec<u8> {
        let mut library = Builder::new();
        library.named(SONAME, name);
        for needed in libraries {
            library.named(NEEDED, needed);
        }
        library.bytes()
    }

    /// An image whose way to sleep is systemd's as Debian ships it, with a
    /// hook of a package's and a unit a target of the sleep wants; a library
    /// found by its link, as Debian's are; a hook and a drop-in the machine
    /// masks, by a link to `/dev/null`; a file below the hooks' directory
    /// and one beside the drop-ins that systemd reads neither of.
    fn image() -> Rootfs {
        let mut rootfs = Rootfs::new();
        let systemd = || {
            program(
                &["libsystemd-shared-257.so", "libc.so.6"],
                Some(SYSTEMD_LIBRARIES),
            )
        };
        let files: Vec<(&str, Vec<u8>)> = vec![
            ("/lib64/ld-linux-x86-64.so.2", Builder::new().bytes()),
            ("/usr/lib/x86_64-linux-gnu/libc.so.6", library("libc.so.6", &[])),
            ("/usr/lib/x86_64-linux-gnu/libcrypto.so.3", library("libcrypto.so.3", &["libc.so.6"])),
            (
                "/usr/lib/x86_64-linux-gnu/systemd/libsystemd-shared-257.so",
                library("libsystemd-shared-257.so", &["libcrypto.so.3", "libc.so.6"]),
            ),
            (
                "/usr/lib/x86_64-linux-gnu/libdbus-1.so.3.32.4",
                library("libdbus-1.so.3", &["libc.so.6"]),
            ),
            ("/usr/lib/systemd/systemd", systemd()),
            ("/usr/lib/systemd/systemd-executor", systemd()),
            ("/usr/lib/systemd/systemd-logind", systemd()),
            ("/usr/lib/systemd/systemd-sleep", systemd()),
            ("/usr/bin/dbus-daemon", program(&["libdbus-1.so.3", "libc.so.6"], None)),
            ("/usr/bin/sh", program(&["libc.so.6"], None)),
            ("/usr/bin/vendor-sleep", program(&["libc.so.6"], None)),
            ("/usr/bin/unrelated", program(&["libc.so.6"], None)),
            (
                "/usr/sbin/NetworkManager",
                program(&["libglib-2.0.so.0", "libc.so.6"], None),
            ),
            (
                "/usr/lib/x86_64-linux-gnu/libglib-2.0.so.0",
                library("libglib-2.0.so.0", &["libc.so.6"]),
            ),
            (
                "/usr/lib/systemd/system/NetworkManager.service",
                b"[Service]\nExecStart=/usr/sbin/NetworkManager --no-daemon\n".to_vec(),
            ),
            ("/usr/lib/systemd/system-sleep/hdparm", b"#!/bin/sh\nexit 0\n".to_vec()),
            ("/usr/lib/systemd/system-sleep/old/hdparm", b"#!/bin/sh\nexit 1\n".to_vec()),
            (
                "/usr/lib/systemd/system/dbus.service",
                b"[Service]\nExecStart=/usr/bin/dbus-daemon --system\n".to_vec(),
            ),
            (
                "/usr/lib/systemd/system/systemd-suspend.service",
                b"[Unit]\nRequires=sleep.target\n[Service]\nType=oneshot\nExecStart=/usr/lib/systemd/systemd-sleep suspend\n".to_vec(),
            ),
            ("/usr/lib/systemd/system/sleep.target", b"[Unit]\nDescription=Sleep\n".to_vec()),
            ("/usr/lib/systemd/system/suspend.target", b"[Unit]\nDescription=Suspend\n".to_vec()),
            (
                "/usr/lib/systemd/system/vendor-sleep.service",
                b"[Service]\nExecStart=-vendor-sleep --before\n".to_vec(),
            ),
            (
                "/usr/lib/systemd/system/unrelated.service",
                b"[Service]\nExecStart=/usr/bin/unrelated\n".to_vec(),
            ),
            (
                "/etc/systemd/system/systemd-suspend.service.d/atomos.conf",
                b"[Service]\nEnvironment=X=1\n".to_vec(),
            ),
            ("/etc/systemd/sleep.conf", b"[Sleep]\n".to_vec()),
            ("/etc/systemd/sleep.conf.d/atomos.conf", b"[Sleep]\nAllowSuspend=yes\n".to_vec()),
            ("/etc/systemd/sleep.conf.d/README", b"Drop-ins end in .conf.\n".to_vec()),
            ("/etc/ld.so.cache", b"glibc-ld.so.cache1.1".to_vec()),
        ];
        let mut laid: Vec<(&str, Entry)> = files
            .into_iter()
            .map(|(path, bytes)| (path, Entry::file(bytes, 0o755)))
            .collect();
        let links = [
            ("/bin", "usr/bin"),
            (
                "/usr/lib/x86_64-linux-gnu/libdbus-1.so.3",
                "libdbus-1.so.3.32.4",
            ),
            ("/etc/systemd/system-sleep/vendor", "/dev/null"),
            ("/etc/systemd/sleep.conf.d/vendor.conf", "/dev/null"),
        ];
        laid.extend(
            links
                .into_iter()
                .map(|(path, target)| (path, Entry::symlink(target))),
        );
        laid.push((
            "/usr/lib/systemd/system/sleep.target.wants/vendor-sleep.service",
            Entry::symlink("../vendor-sleep.service"),
        ));
        as_packages_lay(&mut rootfs, laid);
        rootfs
    }

    /// `entries` laid in `rootfs` as packages lay them: what lies where
    /// systemd reads units only the unit builder writes, and an image's
    /// packages bring the rest.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn as_packages_lay(rootfs: &mut Rootfs, entries: Vec<(&str, Entry)>) {
        rootfs
            .undergo(
                &[],
                entries
                    .into_iter()
                    .map(|(path, entry)| (path.trim_start_matches('/').to_owned(), entry))
                    .collect(),
            )
            .expect("laid");
    }

    /// `path` taken out of `rootfs` as a package's removal takes it.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn taken_out(rootfs: &mut Rootfs, path: &str) {
        rootfs
            .undergo(&[path.trim_start_matches('/').to_owned()], Vec::new())
            .expect("taken out");
    }

    #[test]
    fn the_way_s_files_are_derived_from_the_image_s_programs_units_and_hooks() {
        let rootfs = image();
        let Listed { paths, bytes } = listed(&rootfs).expect("listed");
        assert_eq!(
            paths,
            [
                "/etc/ld.so.cache",
                "/etc/systemd/sleep.conf",
                "/etc/systemd/sleep.conf.d/atomos.conf",
                "/etc/systemd/system/systemd-suspend.service.d/atomos.conf",
                "/lib64/ld-linux-x86-64.so.2",
                "/usr/bin/dbus-daemon",
                "/usr/bin/sh",
                "/usr/bin/vendor-sleep",
                "/usr/lib/systemd/system-sleep/hdparm",
                "/usr/lib/systemd/system/NetworkManager.service",
                "/usr/lib/systemd/system/sleep.target",
                "/usr/lib/systemd/system/suspend.target",
                "/usr/lib/systemd/system/systemd-suspend.service",
                "/usr/lib/systemd/system/vendor-sleep.service",
                "/usr/lib/systemd/systemd",
                "/usr/lib/systemd/systemd-executor",
                "/usr/lib/systemd/systemd-logind",
                "/usr/lib/systemd/systemd-sleep",
                "/usr/lib/x86_64-linux-gnu/libc.so.6",
                "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
                "/usr/lib/x86_64-linux-gnu/libdbus-1.so.3.32.4",
                "/usr/lib/x86_64-linux-gnu/libglib-2.0.so.0",
                "/usr/lib/x86_64-linux-gnu/systemd/libsystemd-shared-257.so",
                "/usr/sbin/NetworkManager",
            ]
        );
        let total: u64 = paths
            .iter()
            .map(|path| {
                super::followed(&rootfs, path)
                    .expect("walked")
                    .map_or(0, |(_, bytes)| u64::try_from(bytes.len()).expect("a size"))
                    .div_ceil(4096)
                    * 4096
            })
            .sum();
        assert_eq!(bytes, total);
    }

    #[test]
    fn the_list_is_laid_where_the_program_reads_it_in_its_form() {
        let mut rootfs = image();
        let listed = laid(&mut rootfs).expect("laid");
        let text = rootfs
            .read(atomos_resident_interface::list::PATH)
            .expect("the list");
        let text = String::from_utf8(text.to_vec()).expect("text");
        assert!(text.starts_with("# Written by atomos: every file the way to sleep"));
        assert_eq!(
            atomos_resident_interface::list::read(&text),
            Ok(listed.paths)
        );
    }

    #[test]
    fn a_program_the_way_runs_that_the_image_lacks_is_named() {
        let mut rootfs = image();
        rootfs
            .remove("/usr/lib/systemd/systemd-sleep")
            .expect("taken out");
        assert!(matches!(
            listed(&rootfs),
            Err(Unlisted::Missing(program)) if program == "/usr/lib/systemd/systemd-sleep"
        ));
        let mut rootfs = image();
        rootfs
            .remove("/usr/lib/systemd/systemd-executor")
            .expect("taken out");
        assert!(matches!(
            listed(&rootfs),
            Err(Unlisted::Missing(program)) if program == "/usr/lib/systemd/systemd-executor"
        ));
    }

    #[test]
    fn a_library_the_image_lacks_is_named_with_the_program_that_needs_it() {
        let mut rootfs = image();
        rootfs
            .remove("/usr/lib/x86_64-linux-gnu/libcrypto.so.3")
            .expect("taken out");
        assert!(matches!(
            listed(&rootfs),
            Err(Unlisted::Unloadable { program, .. }) if program == "/usr/lib/systemd/systemd"
        ));
    }

    #[test]
    fn a_program_logind_waits_for_is_listed_where_the_image_carries_its_unit() {
        let mut rootfs = image();
        taken_out(
            &mut rootfs,
            "/usr/lib/systemd/system/NetworkManager.service",
        );
        let Listed { paths, .. } = listed(&rootfs).expect("listed");
        for gone in [
            "/usr/sbin/NetworkManager",
            "/usr/lib/x86_64-linux-gnu/libglib-2.0.so.0",
        ] {
            assert!(!paths.contains(&gone.to_owned()), "{gone} listed");
        }
    }

    /// The image of [`image`] with `files` written over it.
    fn with(files: &[(&str, &[u8])]) -> Rootfs {
        let mut rootfs = image();
        as_packages_lay(
            &mut rootfs,
            files
                .iter()
                .map(|(path, bytes)| (*path, Entry::file(*bytes, 0o755)))
                .collect(),
        );
        rootfs
    }

    #[test]
    fn a_unit_the_sleep_s_units_want_or_require_by_a_setting_is_the_way_s() {
        let wanted = program(&["libc.so.6"], None);
        let rootfs = with(&[
            (
                "/usr/lib/systemd/system/suspend.target",
                b"[Unit]\nDescription=Suspend\nBindsTo=systemd-suspend.service\nWants=wanted.service\n",
            ),
            // A drop-in's requirement; an empty `Wants=` takes none back.
            (
                "/etc/systemd/system/sleep.target.d/atomos.conf",
                b"[Unit]\nRequires=required.service\nWants=\n",
            ),
            // What a wanted unit wants, in turn.
            (
                "/usr/lib/systemd/system/wanted.service",
                b"[Unit]\nWants=further.service\n[Service]\nExecStart=/usr/bin/wanted\n",
            ),
            (
                "/usr/lib/systemd/system/required.service",
                b"[Service]\nExecStart=/usr/bin/required\n",
            ),
            // A program another unit starts too: listed once.
            (
                "/usr/lib/systemd/system/further.service",
                b"[Service]\nExecStart=/usr/bin/further\nExecStartPost=/usr/bin/wanted\n",
            ),
            ("/usr/bin/wanted", &wanted),
            ("/usr/bin/required", &wanted),
            ("/usr/bin/further", &wanted),
        ]);
        let Listed { paths, .. } = listed(&rootfs).expect("listed");
        for held in [
            "/etc/systemd/system/sleep.target.d/atomos.conf",
            "/usr/bin/further",
            "/usr/bin/required",
            "/usr/bin/wanted",
            "/usr/lib/systemd/system/further.service",
            "/usr/lib/systemd/system/required.service",
            "/usr/lib/systemd/system/wanted.service",
        ] {
            assert!(
                paths.contains(&held.to_owned()),
                "{held} not listed: {paths:?}"
            );
        }
        assert!(!paths.contains(&"/usr/bin/unrelated".to_owned()));
    }

    #[test]
    fn a_script_run_through_env_holds_env_and_the_program_env_finds() {
        let rootfs = with(&[
            (
                "/usr/lib/systemd/system-sleep/vendor-py",
                b"#!/usr/bin/env -S python3 -u\nprint()\n",
            ),
            ("/usr/bin/env", &program(&["libc.so.6"], None)),
            ("/usr/bin/python3", &program(&["libc.so.6"], None)),
            // A hook neither a script nor a program: its own file alone,
            // which systemd-sleep tries to run.
            ("/usr/lib/systemd/system-sleep/vendor-text", b"suspend\n"),
        ]);
        let Listed { paths, .. } = listed(&rootfs).expect("listed");
        for held in [
            "/usr/bin/env",
            "/usr/bin/python3",
            "/usr/lib/systemd/system-sleep/vendor-py",
            "/usr/lib/systemd/system-sleep/vendor-text",
        ] {
            assert!(
                paths.contains(&held.to_owned()),
                "{held} not listed: {paths:?}"
            );
        }
        // A program `env` is to run that the image lacks is named.
        let rootfs = with(&[
            (
                "/usr/lib/systemd/system-sleep/vendor-py",
                b"#!/usr/bin/env python3\nprint()\n",
            ),
            ("/usr/bin/env", &program(&["libc.so.6"], None)),
        ]);
        assert!(matches!(
            listed(&rootfs),
            Err(Unlisted::Missing(program)) if program == "python3"
        ));
    }

    #[test]
    fn the_plugins_a_program_logind_waits_for_loads_are_the_way_s_with_their_libraries() {
        let plugin = library(
            "libnm-device-plugin-wifi.so",
            &["libmm-glib.so.0", "libc.so.6"],
        );
        let mm = library("libmm-glib.so.0", &["libc.so.6"]);
        let plugins = "/usr/lib/x86_64-linux-gnu/NetworkManager/1.52.0";
        let wifi = format!("{plugins}/libnm-device-plugin-wifi.so");
        let readme = format!("{plugins}/README");
        let files: [(&str, &[u8]); 3] = [
            (&wifi, &plugin),
            (&readme, b"Plugins.\n"),
            ("/usr/lib/x86_64-linux-gnu/libmm-glib.so.0", &mm),
        ];
        let rootfs = with(&files);
        let Listed { paths, .. } = listed(&rootfs).expect("listed");
        assert!(paths.contains(&wifi), "{paths:?}");
        assert!(paths.contains(&"/usr/lib/x86_64-linux-gnu/libmm-glib.so.0".to_owned()));
        assert!(!paths.contains(&readme), "{paths:?}");
        // No unit, no program logind waits for, and no plugin of it.
        let mut rootfs = with(&files);
        taken_out(
            &mut rootfs,
            "/usr/lib/systemd/system/NetworkManager.service",
        );
        let Listed { paths, .. } = listed(&rootfs).expect("listed");
        assert!(!paths.contains(&wifi), "{paths:?}");
    }

    #[test]
    fn a_machine_without_the_sleep_s_configuration_lists_none() {
        let mut rootfs = image();
        rootfs.remove("/etc/systemd/sleep.conf").expect("taken out");
        let Listed { paths, .. } = listed(&rootfs).expect("listed");
        assert!(paths.contains(&"/etc/systemd/sleep.conf.d/atomos.conf".to_owned()));
        assert!(!paths.contains(&"/etc/systemd/sleep.conf".to_owned()));
    }

    #[test]
    fn a_path_the_way_reads_that_goes_round_the_image_s_links_is_named() {
        let mut rootfs = image();
        rootfs.remove("/etc/systemd/sleep.conf").expect("taken out");
        rootfs
            .link("/etc/systemd/sleep.conf", "sleep.conf")
            .expect("linked to itself");
        assert!(matches!(
            listed(&rootfs),
            Err(Unlisted::Unresolvable { path, .. }) if path == "/etc/systemd/sleep.conf"
        ));
        // A library its first program loads, by the loader's walk.
        let mut rootfs = image();
        let libc = "/usr/lib/x86_64-linux-gnu/libc.so.6";
        rootfs.remove(libc).expect("taken out");
        rootfs.link(libc, "libc.so.6").expect("linked to itself");
        assert!(matches!(
            listed(&rootfs),
            Err(Unlisted::Unresolvable { path, .. }) if path == "/usr/lib/systemd/systemd"
        ));
    }

    #[test]
    fn a_way_larger_than_its_bound_is_refused_with_its_largest_files() {
        let rootfs = image();
        let Listed { bytes, .. } = listed(&rootfs).expect("listed");
        let refused = listed_within(&rootfs, bytes - 1).expect_err("refused");
        let Unlisted::Unbounded {
            bytes: said,
            bound,
            largest,
        } = refused
        else {
            panic!("refused otherwise: {refused:?}");
        };
        assert_eq!((said, bound), (bytes, bytes - 1));
        assert_eq!(largest.matches(" bytes)").count(), 3, "{largest}");
        assert!(listed_within(&rootfs, bytes).is_ok());
    }

    #[test]
    fn the_list_is_laid_where_the_image_carries_its_holder_and_nowhere_else() {
        let listed_at = atomos_resident_interface::list::PATH.trim_start_matches('/');
        let mut without = image();
        laid_for_its_holder(&mut without).expect("nothing to lay");
        assert!(!without.entries().contains_key(listed_at));

        let mut with = image();
        with.write(atomos_programs::RESIDENT.path, b"\x7fELF", 0o755)
            .expect("the holder laid");
        // Said in the build's log, with what it holds.
        let log = atomos_testkit::heard::listen();
        laid_for_its_holder(&mut with).expect("laid");
        assert!(with.entries().contains_key(listed_at));
        let Listed { paths, bytes } = listed(&with).expect("listed");
        assert_eq!(
            log.heard(),
            [(
                tracing::Level::INFO,
                format!(
                    "the way to sleep and back: {} files, {} KiB, held in memory",
                    paths.len(),
                    bytes / 1024
                )
            )]
        );
    }
}
