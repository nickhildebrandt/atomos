// SPDX-License-Identifier: Apache-2.0

//! The caches an image carries, made in one phase of the build, last, over
//! its finished tree (roadmap M15.102, M22.390; [the image's
//! caches](../../../../docs/build/image-caches.md)).
//!
//! A program of the image reads some of what it needs out of a cache that
//! another program made from the image's own files: the loader finds a
//! library through `/etc/ld.so.cache`, fontconfig a font through its
//! caches, GTK an icon through its theme's `icon-theme.cache`, `journalctl`
//! explains an entry from the journal's catalogue. systemd remakes the
//! linker's cache and the catalogue at a start where `/etc/.updated` or
//! `/var/.updated` is older than `/usr`, or missing, as it was on every
//! image: about half a second each before `sysinit.target` on every boot
//! ([measurement 0208](../../../../docs/measurements/0208-the-desktop-s-time-to-serve.md)).
//!
//! So the build makes every one of them once every file of the image is in
//! -- the steps run, atomos's own files laid, the package tooling out, whose
//! going sets off `ldconfig`'s trigger (`DONE_AGAIN`) -- one maker for
//! each cache, in this order:
//!
//! 1. the image's eight cache builders, its own programs, in the build
//!    sandbox under the grant of their own (CONTRIBUTING §15.18, Q-664,
//!    D-20261227-1526-2), through the module kit's one step to them,
//!    [`atomos_modulekit::sandbox::Cache::made`], which is given the
//!    finished tree and names no program: the linker's cache, the fonts',
//!    the icon themes', the compiled schemas, GIO's modules',
//!    gdk-pixbuf's loaders', udev's hardware database and the journal's
//!    catalogue. The tree is compared before and after, and a path none
//!    of them declares stops the build; `ldconfig`'s auxiliary cache,
//!    which records the sandbox's inode numbers, is taken out after;
//! 2. shared-mime-info's database, which `update-mime-database` made among
//!    the builders until decision 0393: by atomos's own Rust (`mime`,
//!    `atomos_mime`), from the packages' definitions in the tree;
//! 3. the two stamps `ConditionNeedsUpdate=` reads, last, as
//!    `systemd-update-done` writes them at a start that made the caches.
//!
//! The stamps stop every unit with `ConditionNeedsUpdate=`, not only those
//! whose cache this makes. So before anything is made, each such unit the
//! finished tree holds, read as systemd reads its directories, is one of
//! five this phase knows, each with why its work is in the image; any other
//! refuses the build, naming it, before its work is silently never done.
//! The phase holds the image to the work of those five it does not make
//! itself: every account a `sysusers.d` file names is in `/etc/passwd` and
//! `/etc/group`; no hardware database or its files is in `/etc`; and where
//! the unit that compiles the hardware database is, the image's
//! `systemd-hwdb` compiles it here, or udev's package compiled it -- and
//! after the builders the database is there, which `systemd-hwdb` takes
//! away where it finds no hardware description to compile.

mod mime;
mod view;

use std::collections::{BTreeMap, BTreeSet};

// Every unit with `ConditionNeedsUpdate=` an image may hold, with why its
// work is in the image once the stamps say it is done: the list the image's
// claim that none of them ran reads too.
use atomos_config::expectations::UPDATED_IN_THE_BUILD;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modulekit::sandbox::{Cache, Refusal, Sandbox};

pub(crate) use view::{Is, View};

/// The triggers of dpkg that taking the package tooling out sets off and
/// whose work this phase does after it, over the tree without the tooling,
/// each with the builder that does it: `ldconfig`'s, by
/// [`Cache::Libraries`]. A trigger a package sets off as it goes needs no
/// dpkg to run it where its builder runs in the image.
pub(crate) const DONE_AGAIN: &[(&str, Cache)] = &[("ldconfig", Cache::Libraries)];

/// The stamps `ConditionNeedsUpdate=` compares with `/usr`, laid with the
/// image's one time as `/usr` has it.
pub(crate) const STAMPS: [&str; 2] = ["/etc/.updated", "/var/.updated"];

/// What `systemd-update-done` writes into each stamp: the time of `/usr`
/// it brought `/etc` and `/var` up to, in nanoseconds -- the image's, 0.
const STAMP: &[u8] =
    b"# This file was created by systemd-update-done. The timestamp below is the\n\
# modification time of /usr/ for which the most recent updates of /etc/ and\n\
# /var/ have been applied. See man:systemd-update-done.service(8) for details.\n\
TIMESTAMP_NSEC=0\n";

/// The directories systemd reads the system's units from in an image, and
/// so their drop-ins.
const UNITS: [&str; 3] = [
    "/etc/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
];

/// The conditions and assertions the stamps answer.
const NEEDS_UPDATE: [&[u8]; 2] = [b"ConditionNeedsUpdate", b"AssertNeedsUpdate"];

/// The hardware database udev reads first, and the files it is compiled
/// from, in `/etc`: where either is in the image, `systemd-hwdb-update`
/// would compile at a start, which the stamps keep it from.
const HARDWARE_IN_ETC: [&str; 2] = ["/etc/udev/hwdb.bin", "/etc/udev/hwdb.d"];

/// The hardware database udev reads in `/usr`: compiled by the image's
/// `systemd-hwdb` in the build ([`Cache::HardwareDatabase`]).
const HARDWARE: &str = "/usr/lib/udev/hwdb.bin";

/// The unit that compiles the hardware database at a start where it is
/// missing.
const HARDWARE_UNIT: &str = "systemd-hwdb-update.service";

/// The directories `systemd-sysusers` reads the accounts to make from, the
/// first preferred.
const ACCOUNTS: [&str; 3] = [
    "/etc/sysusers.d",
    "/usr/local/lib/sysusers.d",
    "/usr/lib/sysusers.d",
];

/// The image's users.
const PASSWD: &str = "/etc/passwd";

/// The image's groups.
const GROUP: &str = "/etc/group";

/// Why the caches could not be made.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A line of a `sysusers.d` file this phase does not read.
    #[error("{path}:{line}: {why}")]
    Unread {
        /// The file.
        path: String,
        /// The line, counted from 1.
        line: usize,
        /// What it is.
        why: &'static str,
    },
    /// A unit whose work the stamps would stop, and which atomos does not
    /// know.
    #[error(
        "{unit} ({path}) runs only where /etc or /var needs an update (ConditionNeedsUpdate=), \
         and the image's stamps say neither does: its work would never be done. Its work is to \
         be made in the build like the linker's cache, and the unit named with why (roadmap \
         M15.102)"
    )]
    Unknown {
        /// The unit.
        unit: String,
        /// The file that says it.
        path: String,
    },
    /// A hardware database, or its files, in `/etc`, which
    /// `systemd-hwdb-update` would compile at a start but for the stamps.
    #[error(
        "{path} is in the image: udev's hardware database would be compiled again at a start, \
         which the image's stamps keep from happening. The hardware database is the one in \
         {HARDWARE}, which the build compiles"
    )]
    HardwareInEtc {
        /// What is there.
        path: String,
    },
    /// An account a `sysusers.d` file names that the image does not hold,
    /// which `systemd-sysusers` would make at a start but for the stamps.
    #[error(
        "{path}:{line}: the image holds no account {account}, which systemd-sysusers would make \
         at a start, and the image's stamps keep it from running: the account is to be made in \
         the build, by the package that names it or by the configuration"
    )]
    AccountUnmade {
        /// The file.
        path: String,
        /// The line, counted from 1.
        line: usize,
        /// The user or group.
        account: String,
    },
    /// The unit that compiles the hardware database where it is missing,
    /// in an image without it and without what compiles it in the build.
    #[error(
        "{path} compiles udev's hardware database at a start where {HARDWARE} is missing, as it \
         is in this image, and the image's stamps keep it from running: the database is \
         compiled in the build by the image's {} from {}, which this image does not hold",
        Cache::HardwareDatabase.program(),
        Cache::HardwareDatabase.source()
    )]
    HardwareUnmade {
        /// The unit's file.
        path: String,
    },
    /// The unit that compiles the hardware database where it is missing,
    /// in an image the image's `systemd-hwdb` left without it: it compiles
    /// nothing from a directory that holds no hardware description, and
    /// takes away the database that was there.
    #[error(
        "{path} compiles udev's hardware database at a start where {HARDWARE} is missing, and \
         the image's stamps keep it from running: the image's {} ran over {} in the build and \
         left no {HARDWARE}, as it does where that directory holds no hardware description \
         (*.hwdb)",
        Cache::HardwareDatabase.program(),
        Cache::HardwareDatabase.source()
    )]
    HardwareLeftUnmade {
        /// The unit's file.
        path: String,
    },
    /// The image's cache builders could not run over the finished tree,
    /// changed what none of them declares, or left an auxiliary cache that
    /// could not be taken out (CONTRIBUTING §15.18).
    #[error("the image's cache builders, run last over the finished tree")]
    Builders(#[source] Refusal),
    /// shared-mime-info's database could not be compiled from the image's
    /// definitions (decision 0393).
    #[error("shared-mime-info's database could not be compiled from the image's definitions")]
    MimeDatabase(#[source] Box<atomos_mime::Undefined>),
    /// The tree refused shared-mime-info's database.
    #[error("shared-mime-info's database could not be written into the image")]
    MimeDatabaseLaid(#[source] Box<atomos_modulekit::rootfs::Error>),
    /// A path of shared-mime-info's definitions is a link, or the
    /// definitions' directory is no directory: the build reads them as
    /// files, and one it passed over would be missing from the database.
    #[error("shared-mime-info's definitions hold /{path}, which is no file the build reads")]
    MimePackageLinked {
        /// The path, as the image keys it.
        path: String,
    },
    /// The tree could not be written.
    #[error("the image's caches could not be laid in its tree")]
    Tree(#[source] Box<atomos_modulekit::rootfs::Error>),
    /// What the phase laid answers a rule of the audit's that a path
    /// answers by itself ([`crate::audit::laid_after_fits`]).
    #[error(transparent)]
    Audit(#[from] crate::audit::Carries),
    /// A path a cache is made from goes round the image's links, a fault
    /// of what laid them.
    #[error(transparent)]
    Links(#[from] atomos_modulekit::rootfs::Unresolvable),
}

/// Whether a unit file's or a drop-in's `text` asks whether an update is
/// needed: a key the stamps answer, with or without blanks around its `=`,
/// as systemd's parser reads it.
fn asks_for_an_update(text: &[u8]) -> bool {
    text.split(|byte| *byte == b'\n').any(|line| {
        let mut sides = line.splitn(2, |byte| *byte == b'=');
        let (Some(key), Some(value)) = (sides.next(), sides.next()) else {
            return false;
        };
        // An empty value clears the conditions before it, and asks nothing.
        NEEDS_UPDATE.contains(&key.trim_ascii()) && !value.trim_ascii().is_empty()
    })
}

/// Whether `entry` masks the unit or drop-in of its name: a link to
/// `/dev/null`, or an empty file, as systemd reads one.
fn masks(entry: &atomos_modulekit::rootfs::Entry) -> bool {
    match &entry.content {
        Content::Symlink(target) => target == "/dev/null",
        Content::File(bytes) => bytes.is_empty(),
        Content::Directory | Content::HardLink(_) => false,
    }
}

/// The units of `tree` that run only where an update is needed, each with
/// the file that says it -- the unit's own or a drop-in's -- as systemd
/// reads them: a name in an earlier directory hides the same name in a
/// later one, a masked unit asks nothing, a hidden file is passed over, and
/// a link is the file it leads to, an alias named by that file's name.
fn needing_updates(tree: &Rootfs) -> Result<Vec<(String, String)>, Error> {
    // Each entry and each drop-in by its own name, as the directory that
    // holds it first has it: the unit it is -- a link's by the name of the
    // file it leads to -- and its path, or `None` where it masks.
    let mut units: BTreeMap<String, Option<(String, String)>> = BTreeMap::new();
    let mut drop_ins: BTreeMap<(String, String), Option<String>> = BTreeMap::new();
    for directory in UNITS {
        let view = View::of(tree, &[], &[directory.to_owned()])?;
        let Some(key) = view.directory(directory) else {
            continue;
        };
        for (name, entry) in view.children(&key) {
            let path = format!("{directory}/{name}");
            if let Some(unit) = name.strip_suffix(".d")
                && let Some(key) = view.directory(&path)
            {
                let inside = View::of(tree, &[], std::slice::from_ref(&path))?;
                for (conf, entry) in inside.children(&key) {
                    if extension(conf) == Some("conf") && !conf.starts_with('.') {
                        drop_ins
                            .entry((unit.to_owned(), conf.to_owned()))
                            .or_insert((!masks(entry)).then(|| format!("{path}/{conf}")));
                    }
                }
            } else if masks(entry) || view.is(&path) == Is::File {
                let unit = view
                    .file(&path)
                    .and_then(|(real, _)| real.rsplit('/').next().map(str::to_owned))
                    .unwrap_or_else(|| name.to_owned());
                units
                    .entry(name.to_owned())
                    .or_insert((!masks(entry)).then_some((unit, path)));
            }
        }
    }
    let read = |path: &str| -> Result<bool, Error> {
        Ok(View::of(tree, &[path.to_owned()], &[])?
            .read(path)
            .is_some_and(asks_for_an_update))
    };
    // A unit masked under its own name is masked under every alias too.
    let masked = |unit: &str| units.get(unit).is_some_and(Option::is_none);
    let mut found = Vec::new();
    for (unit, path) in units.values().flatten() {
        if !masked(unit) && read(path)? {
            found.push((unit.clone(), path.clone()));
        }
    }
    for ((unit, _), path) in drop_ins {
        if let Some(path) = path
            && !masked(&unit)
            && read(&path)?
        {
            found.push((unit, path));
        }
    }
    Ok(found)
}

/// An image's accounts: its users by name, and its groups by name with
/// their members.
type Accounts = (BTreeSet<String>, BTreeMap<String, BTreeSet<String>>);

/// The accounts the image holds, by name: `/etc/passwd`'s users, and
/// `/etc/group`'s groups with their members.
fn accounts(tree: &Rootfs) -> Result<Accounts, Error> {
    let view = View::of(tree, &[PASSWD.to_owned(), GROUP.to_owned()], &[])?;
    let lines = |path: &str| -> Vec<Vec<String>> {
        String::from_utf8_lossy(view.read(path).unwrap_or_default())
            .lines()
            .map(|line| line.split(':').map(str::to_owned).collect())
            .collect()
    };
    let users = lines(PASSWD)
        .into_iter()
        .filter_map(|fields| fields.into_iter().next())
        .collect();
    let groups = lines(GROUP)
        .into_iter()
        .filter_map(|fields| {
            let members = fields.get(3).map_or_default(|members| {
                members
                    .split(',')
                    .filter(|member| !member.is_empty())
                    .map(str::to_owned)
                    .collect()
            });
            Some((fields.into_iter().next()?, members))
        })
        .collect();
    Ok((users, groups))
}

/// The fields of a line of a `sysusers.d` file: split at blanks, a field
/// in double or single quotes whole, as `extract_first_word` reads them.
fn fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut field: Option<String> = None;
    let mut quote = None;
    for character in line.chars() {
        match (quote, character) {
            (Some(open), _) if character == open => quote = None,
            (None, '"' | '\'') => {
                quote = Some(character);
                field.get_or_insert_default();
            }
            (None, ' ' | '\t') => fields.extend(field.take()),
            _ => field.get_or_insert_default().push(character),
        }
    }
    fields.extend(field);
    fields
}

/// Refuse an account a `sysusers.d` file of the image names that the image
/// does not hold: `systemd-sysusers` would make it at a start, which the
/// stamps keep from running. A file is read as systemd reads the
/// directories -- a name in an earlier one hides the same name in a later
/// one, a link to `/dev/null` masks it -- and its lines that make an
/// account (`u`, `g`, `m`) are each held to `/etc/passwd` and `/etc/group`;
/// `r` makes none.
fn every_account_is_made(tree: &Rootfs) -> Result<(), Error> {
    let directories = ACCOUNTS.map(str::to_owned);
    let view = View::of(tree, &[], &directories)?;
    let mut files: BTreeMap<&str, String> = BTreeMap::new();
    for directory in ACCOUNTS {
        let Some(key) = view.directory(directory) else {
            continue;
        };
        for (name, _) in view.children(&key) {
            if extension(name) == Some("conf") && !name.starts_with('.') {
                files
                    .entry(name)
                    .or_insert_with(|| format!("{directory}/{name}"));
            }
        }
    }
    let (users, groups) = accounts(tree)?;
    for path in files.values() {
        let Some(text) = view.read(path) else {
            continue;
        };
        for (number, line) in String::from_utf8_lossy(text).lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields = fields(line);
            let field = |at: usize| fields.get(at).map_or("-", String::as_str);
            let unread = |why| Error::Unread {
                path: path.clone(),
                line: number + 1,
                why,
            };
            if fields.iter().take(3).any(|field| field.contains('%')) {
                return Err(unread("a specifier, which this check does not resolve"));
            }
            let (name, unmade) = match field(0).chars().next() {
                Some('u') => {
                    // A user of no group named by its id gets a group of
                    // its own name.
                    let own_group = !field(2).contains(':');
                    let made =
                        users.contains(field(1)) && (!own_group || groups.contains_key(field(1)));
                    (field(1), !made)
                }
                Some('g') => (field(1), !groups.contains_key(field(1))),
                // A member it would make too, where it is missing.
                Some('m') => (
                    field(1),
                    !(users.contains(field(1))
                        && groups
                            .get(field(2))
                            .is_some_and(|members| members.contains(field(1)))),
                ),
                Some('r') => continue,
                _ => return Err(unread("a line systemd-sysusers does not read")),
            };
            if unmade {
                return Err(Error::AccountUnmade {
                    path: path.clone(),
                    line: number + 1,
                    account: name.to_owned(),
                });
            }
        }
    }
    Ok(())
}

/// Refuse a unit the stamps would stop and atomos does not know, an account
/// `systemd-sysusers` would make at a start, and a hardware database to
/// compile at a start: in `/etc`, or missing in `/usr` where the image's
/// `systemd-hwdb` does not compile it in the build. The file of the unit
/// that compiles the hardware database at a start, where the image has it:
/// what [`the_hardware_database_is_made`] holds the builders to.
fn every_update_is_done(tree: &Rootfs) -> Result<Option<String>, Error> {
    let needing = needing_updates(tree)?;
    if let Some((unit, path)) = needing
        .iter()
        .find(|(unit, _)| !UPDATED_IN_THE_BUILD.iter().any(|(known, _)| known == unit))
    {
        return Err(Error::Unknown {
            unit: unit.clone(),
            path: path.clone(),
        });
    }
    every_account_is_made(tree)?;
    let view = View::of(
        tree,
        &[HARDWARE_IN_ETC[0].to_owned(), HARDWARE.to_owned()],
        &[HARDWARE_IN_ETC[1].to_owned()],
    )?;
    if let Some(path) = HARDWARE_IN_ETC
        .into_iter()
        .find(|path| match view.is(path) {
            Is::File => true,
            Is::Directory => view
                .directory(path)
                .is_some_and(|key| view.children(&key).next().is_some()),
            Is::Nothing => false,
        })
    {
        return Err(Error::HardwareInEtc {
            path: path.to_owned(),
        });
    }
    let unit = needing
        .into_iter()
        .find(|(unit, _)| unit == HARDWARE_UNIT)
        .map(|(_, path)| path);
    if let Some(path) = &unit
        && view.is(HARDWARE) != Is::File
        && !Cache::HardwareDatabase.runs_in(tree)
    {
        return Err(Error::HardwareUnmade { path: path.clone() });
    }
    Ok(unit)
}

/// Refuse a tree the cache builders left without the hardware database
/// where `unit`, the file of the unit that compiles it at a start, is in
/// the image: `systemd-hwdb` exits 0 over a directory of no hardware
/// description, taking the database away, and the stamps keep the unit
/// from compiling one.
fn the_hardware_database_is_made(tree: &Rootfs, unit: Option<String>) -> Result<(), Error> {
    match unit {
        Some(path) if View::of(tree, &[HARDWARE.to_owned()], &[])?.is(HARDWARE) != Is::File => {
            Err(Error::HardwareLeftUnmade { path })
        }
        _ => Ok(()),
    }
}

/// What follows the last `.` of `name` after its first byte, in its case,
/// as Linux names files and systemd reads a name's end.
fn extension(name: &str) -> Option<&str> {
    std::path::Path::new(name)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
}

/// `contents` at `path` in `tree`, everybody's to read.
fn laid(tree: &mut Rootfs, path: &str, contents: &[u8]) -> Result<(), Error> {
    tree.write(path, contents, 0o644)
        .map_err(|error| Error::Tree(Box::new(error)))
}

/// What the phase made: the cache builders that ran, in order, and the
/// paths atomos wrote itself, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// The image's cache builders that ran ([`Cache::runs_in`]).
    pub ran: Vec<Cache>,
    /// The stamps.
    pub written: Vec<String>,
}

/// Make every cache of `tree`, the finished tree, and lay the stamps that
/// say they are made: the refusals first, then the image's cache builders
/// in `sandbox`, dated `epoch` where the build has one, then the stamps.
/// Every path the phase changed is then asked the audit's rules a path
/// answers by itself, as the audit, which reads dpkg's database, ran before
/// the package tooling went.
///
/// # Errors
///
/// [`Error`], naming what it is about: a unit the stamps would stop whose
/// work is not made, a builder that could not run or changed a path none
/// declares -- a catalogue file `journalctl` refuses among them, which it
/// names with its line in what the programs said --, a hardware database
/// the builders left unmade where its unit is, or a path laid that the
/// audit refuses.
pub fn built(tree: &mut Rootfs, sandbox: &dyn Sandbox, epoch: Option<u64>) -> Result<Made, Error> {
    let before = tree.mark();
    let hardware_unit = every_update_is_done(tree)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the engine's stage that makes the image's caches alone runs the image's cache builders, once, over the finished tree (§15.18, §7a rule 17)"
    )]
    let ran = Cache::made(sandbox, tree, epoch);
    let ran = ran.map_err(Error::Builders)?;
    the_hardware_database_is_made(tree, hardware_unit)?;
    let mut written = Vec::new();
    if mime::written(tree)? {
        written.push(format!("/{}", mime::DATABASE));
    }
    for stamp in STAMPS {
        laid(tree, stamp, STAMP)?;
        written.push(stamp.to_owned());
    }
    crate::audit::laid_after_fits(tree, &tree.since(before).unwrap_or_default())?;
    Ok(Made { ran, written })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use atomos_modulekit::rootfs::{Owner, Rootfs};
    use atomos_modulekit::sandbox::{
        Cache, Grant, Holder, LIBRARIES_AUXILIARY, Refusal, Refusing, SOURCE_DATE_EPOCH, Sandbox,
    };

    use super::{Error, HARDWARE, Made, STAMP, STAMPS, UPDATED_IN_THE_BUILD, built, laid};

    /// Where `journalctl` writes the journal's catalogue.
    const CATALOGUE: &str = "/var/lib/systemd/catalog/database";

    /// What the stand-in for the build sandbox saw when it ran the builders:
    /// the grant's holder, its commands and its variables, and the journal's
    /// catalogue and the first stamp as the tree held them then.
    type Seen = (
        Holder,
        Vec<Vec<String>>,
        Vec<(String, String)>,
        Option<Vec<u8>>,
        bool,
    );

    /// The build sandbox, standing in: each builder's command writes the
    /// paths its program writes -- `ldconfig` its cache and its auxiliary
    /// one, the icon cache's builder the cache of the theme it is given,
    /// `systemd-hwdb` the hardware database, or takes it away where
    /// `hwdb.d` holds no hardware description, and `journalctl` the
    /// journal's catalogue -- each saying which program wrote it; writable
    /// by anybody where `careless`, and with a path no builder declares
    /// beside them where `stray` names one.
    #[derive(Default)]
    struct Building {
        seen: Mutex<Vec<Seen>>,
        careless: bool,
        stray: Option<&'static str>,
    }

    impl Sandbox for Building {
        fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
            self.seen.lock().expect("nothing else holds it").push((
                grant.holder(),
                grant.commands().to_vec(),
                grant
                    .variables()
                    .iter()
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect(),
                image.read(CATALOGUE).map(<[u8]>::to_vec),
                image.exists(STAMPS[0]),
            ));
            let mode = if self.careless { 0o666 } else { 0o644 };
            for command in grant.commands() {
                // systemd-hwdb over a directory of no hardware description:
                // it compiles nothing and takes the database away, as
                // systemd 257's `hwdb_update` does, and exits 0.
                if command[0] == "/usr/bin/systemd-hwdb"
                    && !image.entries().keys().any(|path| {
                        path.starts_with("usr/lib/udev/hwdb.d/")
                            && super::extension(path) == Some("hwdb")
                    })
                {
                    if image.exists(HARDWARE) {
                        image.remove(HARDWARE).expect("removed");
                    }
                    continue;
                }
                // The fixture's builders: ldconfig, the icon cache's,
                // systemd-hwdb and journalctl.
                let mut paths = match command[0].as_str() {
                    "/usr/sbin/ldconfig" => vec![
                        "/etc/ld.so.cache".to_owned(),
                        LIBRARIES_AUXILIARY.to_owned(),
                    ],
                    "/usr/bin/systemd-hwdb" => vec![HARDWARE.to_owned()],
                    "/usr/bin/journalctl" => vec![CATALOGUE.to_owned()],
                    _ => vec![format!("{}/icon-theme.cache", command[command.len() - 1])],
                };
                paths.extend(self.stray.map(str::to_owned));
                for path in paths {
                    image
                        .write(&path, command[0].as_bytes(), mode)
                        .expect("written");
                }
            }
            Ok(())
        }
    }

    /// The paths the phase wrote itself in `tree`, with the builders the
    /// stand-in ran: the phase as the build runs it.
    fn made(tree: &mut Rootfs) -> Result<Vec<String>, Error> {
        built(tree, &Building::default(), None).map(|made| made.written)
    }

    /// A finished tree with the linker's configuration and `ldconfig`, one
    /// catalogue entry and `journalctl`, one hardware description and
    /// `systemd-hwdb`, one theme with one icon and the icon cache's builder,
    /// the units of Debian's systemd that ask for an update, and the caches
    /// Debian's triggers left: the icon theme's naming none of its icons, a
    /// catalogue of an entry no file gives, the hardware database udev's
    /// package compiled.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays a tree as the package manager does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn finished() -> Rootfs {
        let mut tree = Rootfs::payload();
        let write = |tree: &mut Rootfs, path: &str, bytes: &[u8]| {
            tree.write(path, bytes, 0o644).expect("written");
        };
        write(&mut tree, "/usr/sbin/ldconfig", b"a program");
        // Where ldconfig writes its auxiliary cache, as libc-bin ships it.
        tree.directory("/var/cache/ldconfig", 0o755, Owner::ROOT)
            .expect("made");
        write(
            &mut tree,
            "/etc/ld.so.conf",
            b"include /etc/ld.so.conf.d/*.conf\n",
        );
        write(&mut tree, "/usr/bin/gtk4-update-icon-cache", b"a program");
        write(&mut tree, "/usr/bin/journalctl", b"a program");
        write(&mut tree, "/usr/bin/systemd-hwdb", b"a program");
        write(
            &mut tree,
            "/usr/lib/udev/hwdb.d/20-usb-vendor-model.hwdb",
            b"usb:v1D6B*\n ID_VENDOR_FROM_DATABASE=Linux Foundation\n",
        );
        write(
            &mut tree,
            "/usr/lib/systemd/catalog/systemd.catalog",
            b"-- fc2e22bc6ee647b6b90729ab34a250b1\nSubject: core\n",
        );
        write(
            &mut tree,
            "/usr/share/icons/hicolor/index.theme",
            b"[Icon Theme]\n",
        );
        write(
            &mut tree,
            "/usr/share/icons/hicolor/scalable/apps/app.svg",
            b"<svg/>",
        );
        write(
            &mut tree,
            "/usr/share/icons/hicolor/icon-theme.cache",
            b"stale",
        );
        write(&mut tree, CATALOGUE, b"stale");
        for (unit, _) in UPDATED_IN_THE_BUILD {
            write(
                &mut tree,
                &format!("/usr/lib/systemd/system/{unit}"),
                b"[Unit]\nConditionNeedsUpdate=/etc\n",
            );
        }
        write(&mut tree, HARDWARE, b"stale");
        tree
    }

    /// Verifies: REQ-BUILD-711, REQ-BUILD-712, REQ-BUILD-713. Technique: scenario. Oracle:
    /// specification.
    #[test]
    fn each_cache_is_made_by_its_one_maker_in_order_and_the_stamps_are_laid_last() {
        let mut tree = finished();
        let building = Building::default();
        let made = built(&mut tree, &building, Some(1_796_774_400)).expect("made");
        assert_eq!(
            made,
            Made {
                ran: vec![
                    Cache::Libraries,
                    Cache::Icons,
                    Cache::HardwareDatabase,
                    Cache::JournalCatalogue,
                ],
                written: vec!["/etc/.updated".to_owned(), "/var/.updated".to_owned()],
            }
        );
        // The builders ran once, first, under their own grant and dated:
        // the catalogue as Debian's trigger left it, and no stamp yet.
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(
            building.seen.into_inner().expect("nothing else holds it"),
            [(
                Holder::CacheBuilders,
                vec![
                    words("/usr/sbin/ldconfig -X"),
                    words(
                        "/usr/bin/gtk4-update-icon-cache --force --quiet /usr/share/icons/hicolor"
                    ),
                    words("/usr/bin/systemd-hwdb --usr --strict update"),
                    words("/usr/bin/journalctl --update-catalog"),
                ],
                vec![(SOURCE_DATE_EPOCH.to_owned(), "1796774400".to_owned())],
                Some(b"stale".to_vec()),
                false,
            )]
        );
        // Each program's cache is the program's, the linker's auxiliary
        // one taken out: the hardware database systemd-hwdb's and the
        // journal's catalogue journalctl's, over what Debian's triggers left.
        assert_eq!(
            tree.read("/etc/ld.so.cache"),
            Some(&b"/usr/sbin/ldconfig"[..])
        );
        assert!(!tree.exists(LIBRARIES_AUXILIARY));
        assert_eq!(
            tree.read("/usr/share/icons/hicolor/icon-theme.cache"),
            Some(&b"/usr/bin/gtk4-update-icon-cache"[..])
        );
        assert_eq!(tree.read(HARDWARE), Some(&b"/usr/bin/systemd-hwdb"[..]));
        assert_eq!(tree.read(CATALOGUE), Some(&b"/usr/bin/journalctl"[..]));
        for stamp in STAMPS {
            let entry = tree.entries().get(&stamp[1..]).expect("laid");
            assert_eq!((tree.read(stamp), entry.mode), (Some(STAMP), 0o644));
        }
        // Made twice, the same bytes.
        let mut again = finished();
        made_again(&mut again);
        assert_eq!(again.entries(), tree.entries());
    }

    /// Each file of the machine's directory `from` laid into `into` -- in
    /// the order of their names, or the reverse where `reversed` -- so
    /// that a directory that keeps the order files came in lists them in
    /// two orders ([`listed`]).
    fn copied(from: &str, into: &std::path::Path, reversed: bool) {
        std::fs::create_dir_all(into).expect("made");
        let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(from)
            .expect("read")
            .map(|entry| entry.expect("an entry").path())
            .collect();
        files.sort();
        if reversed {
            files.reverse();
        }
        for file in files {
            std::fs::copy(&file, into.join(file.file_name().expect("a name"))).expect("copied");
        }
    }

    /// The bytes of the cache `cache` makes by the machine's own program in
    /// a root of the test's own, `root`, from the machine's files it reads
    /// laid there first in the order of their names, or reversed; made
    /// `times` times over, every time the same bytes.
    fn cache_made(cache: Cache, root: &std::path::Path, reversed: bool, times: usize) -> Vec<u8> {
        // The arguments the builders' type fixes, `--root` before them.
        let (made, arguments): (&str, &[&str]) = if cache == Cache::HardwareDatabase {
            (HARDWARE, &["--usr", "--strict", "update"])
        } else {
            (CATALOGUE, &["--update-catalog"])
        };
        let source = cache.source();
        copied(source, &root.join(&source[1..]), reversed);
        let mut bytes: Option<Vec<u8>> = None;
        for _ in 0..times {
            let ran =
                atomos_testkit::run::Run::new(cache.program().rsplit('/').next().expect("a name"))
                    .args(["--root"])
                    .args([root])
                    .args(arguments)
                    .env("LANG", "C")
                    .output()
                    .expect("it runs; the mechanism stage checks that it is installed");
            assert!(
                ran.status.success(),
                "{cache:?}: {}",
                String::from_utf8_lossy(&ran.stderr)
            );
            let now = std::fs::read(root.join(&made[1..])).expect("made");
            if let Some(before) = &bytes {
                assert!(before == &now, "{cache:?} made other bytes again");
            }
            bytes = Some(now);
        }
        bytes.expect("made once at least")
    }

    /// Verifies: REQ-BUILD-712. Technique: metamorphic -- the files one
    /// cache is made from laid in two orders, and the cache made twice.
    /// Oracle: relation (equal bytes; the decision on reproducible builds).
    #[test]
    #[ignore = "an oracle: needs journalctl and systemd-hwdb, and the mechanism stage runs it"]
    fn systemd_s_cache_makers_make_the_same_bytes_from_the_same_files_in_any_order() {
        // systemd's own catalogue files and udev's hardware descriptions,
        // as this machine's packages install them, in one root each time:
        // the hardware database names the file each entry came from, as
        // `--root` gives it, so the root's own path is part of its bytes,
        // where the build's sandbox always gives `/`.
        // The two orders are those the file system lists the files in, as
        // the program reads its directory: laid in reverse, they are listed
        // in reverse where the directory keeps the order files came in,
        // as tmpfs does, and a directory that lists them by a hash of their
        // names whatever the order -- ext4's -- would compare nothing, so
        // the test asks that the orders differ before it compares.
        for cache in [Cache::JournalCatalogue, Cache::HardwareDatabase] {
            let root = tempfile::tempdir().expect("a root");
            let source = root.path().join(&cache.source()[1..]);
            let made = cache_made(cache, root.path(), false, 2);
            assert!(made.len() > 4096, "{cache:?}: {} bytes", made.len());
            let first = listed(&source);
            std::fs::remove_dir_all(&source).expect("taken away");
            let again = cache_made(cache, root.path(), true, 1);
            assert_ne!(
                first,
                listed(&source),
                "{cache:?}: {} lists the files in one order however they were laid, and the \
                 test would compare nothing",
                source.display()
            );
            assert!(
                made == again,
                "{cache:?}: other bytes from the files listed in another order"
            );
        }
    }

    /// The names in `directory` in the order the file system lists them.
    fn listed(directory: &std::path::Path) -> Vec<std::ffi::OsString> {
        std::fs::read_dir(directory)
            .expect("read")
            .map(|entry| entry.expect("an entry").file_name())
            .collect()
    }

    /// The phase over `tree` once more, dated as the first.
    fn made_again(tree: &mut Rootfs) {
        built(tree, &Building::default(), Some(1_796_774_400)).expect("made");
    }

    /// Verifies: REQ-BUILD-711. Technique: partition. Oracle: specification.
    #[test]
    fn where_no_builder_runs_the_sandbox_is_not_asked_and_the_auxiliary_cache_stays() {
        // No program of the eight in the image: nothing is run, and a build
        // without a sandbox makes the rest; what is in the auxiliary
        // cache's place is no ldconfig's of this build, and stays, and so
        // do the caches Debian's triggers left.
        let mut tree = finished();
        for program in [
            "/usr/sbin/ldconfig",
            "/usr/bin/gtk4-update-icon-cache",
            "/usr/bin/systemd-hwdb",
            "/usr/bin/journalctl",
        ] {
            tree.remove(program).expect("removed");
        }
        tree.write(LIBRARIES_AUXILIARY, b"inodes", 0o644)
            .expect("written");
        let made = built(&mut tree, &Refusing, None).expect("made");
        assert_eq!(made.ran, []);
        assert_eq!(made.written, STAMPS);
        assert!(tree.exists(LIBRARIES_AUXILIARY));
        assert_eq!(
            tree.read("/usr/share/icons/hicolor/icon-theme.cache"),
            Some(&b"stale"[..])
        );
    }

    /// Verifies: REQ-BUILD-711. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_builder_s_refusal_stops_the_phase_before_anything_of_atomos_s_is_laid() {
        let mut tree = finished();
        let refused = built(&mut tree, &Refusing, None).expect_err("refused");
        assert!(matches!(refused, Error::Builders(_)), "{refused:?}");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("cache builders") && said.contains("/usr/sbin/ldconfig"),
            "{said}"
        );
        assert_eq!(tree.read(CATALOGUE), Some(&b"stale"[..]));
        assert!(!tree.exists(STAMPS[0]));
    }

    /// Verifies: REQ-BUILD-711. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_path_no_builder_declares_stops_the_phase_named() {
        let mut tree = finished();
        let building = Building {
            stray: Some("/etc/stray.conf"),
            ..Building::default()
        };
        let refused = built(&mut tree, &building, None).expect_err("refused");
        assert!(matches!(refused, Error::Builders(_)), "{refused:?}");
        let said = atomos_error::said(&refused);
        assert!(said.contains("/etc/stray.conf"), "{said}");
        assert!(!tree.exists(STAMPS[0]));
    }

    /// Verifies: REQ-BUILD-711. Technique: fault-injection. Oracle: specification.
    #[test]
    fn what_the_phase_lays_is_asked_the_audit_s_rules_of_a_path() {
        // The audit ran before the package tooling went; a cache anybody
        // may write to is refused as it would have refused it.
        let mut tree = finished();
        let building = Building {
            careless: true,
            ..Building::default()
        };
        let refused = built(&mut tree, &building, None).expect_err("refused");
        assert!(
            matches!(&refused, Error::Audit(crate::audit::Carries::Writable { path, mode: 0o666 })
                if path == "/etc/ld.so.cache"),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-BUILD-713. Technique: partition. Oracle: specification.
    #[test]
    fn a_refusal_comes_before_any_builder_runs() {
        let mut tree = finished();
        tree.write(
            "/usr/lib/systemd/system/vendor.service",
            b"[Unit]\nConditionNeedsUpdate=/etc\n",
            0o644,
        )
        .expect("written");
        let building = Building::default();
        let refused = built(&mut tree, &building, None).expect_err("refused");
        assert!(matches!(refused, Error::Unknown { .. }), "{refused:?}");
        assert_eq!(
            building.seen.into_inner().expect("nothing else holds it"),
            []
        );
    }

    /// Verifies: REQ-BUILD-713. Technique: partition. Oracle: specification.
    #[test]
    fn a_unit_the_stamps_would_stop_and_nobody_knows_refuses_the_build() {
        let mut tree = finished();
        tree.write(
            "/etc/systemd/system/vendor-rebuild.service.d/10-update.conf",
            b"[Unit]\n  AssertNeedsUpdate=/var\n",
            0o644,
        )
        .expect("written");
        let refused = made(&mut tree).expect_err("refused");
        assert!(
            matches!(&refused, Error::Unknown { unit, path }
                if unit == "vendor-rebuild.service"
                    && path == "/etc/systemd/system/vendor-rebuild.service.d/10-update.conf"),
            "{refused:?}"
        );
        assert!(atomos_error::said(&refused).contains("would never be done"));
    }

    /// Verifies: REQ-BUILD-713. Technique: partition. Oracle: specification.
    #[test]
    fn a_unit_is_read_as_systemd_reads_its_directories() {
        let unit = |tree: &mut Rootfs, path: &str, text: &[u8]| {
            tree.write(path, text, 0o644).expect("written");
        };
        // Blanks around the `=`, as systemd's parser takes them.
        let mut tree = finished();
        unit(
            &mut tree,
            "/usr/lib/systemd/system/spaced.service",
            b"[Unit]\nConditionNeedsUpdate = /etc\n",
        );
        assert!(matches!(
            made(&mut tree).expect_err("refused"),
            Error::Unknown { unit, .. } if unit == "spaced.service"
        ));
        // Masked by a link to `/dev/null` in an earlier directory, drop-ins
        // and all; and a file of the same name there hides the later one.
        for (path, hides) in [
            ("/etc/systemd/system/spaced.service", None),
            ("/etc/systemd/system/spaced.service", Some(&b"[Unit]\n"[..])),
        ] {
            let mut tree = finished();
            unit(
                &mut tree,
                "/usr/lib/systemd/system/spaced.service",
                b"[Unit]\nConditionNeedsUpdate = /etc\n",
            );
            if let Some(text) = hides {
                unit(&mut tree, path, text);
            } else {
                tree.link(path, "/dev/null").expect("linked");
                unit(
                    &mut tree,
                    "/usr/lib/systemd/system/spaced.service.d/10-update.conf",
                    b"[Unit]\nAssertNeedsUpdate=/var\n",
                );
            }
            assert_eq!(
                made(&mut tree).expect("made"),
                made(&mut finished()).expect("made")
            );
        }
        // Hidden by its own name, though a link of that name leads to a
        // unit of another; an empty value asks nothing; a hidden drop-in is
        // passed over.
        let mut tree = finished();
        unit(
            &mut tree,
            "/usr/lib/systemd/system/spaced.service",
            b"[Unit]\nConditionNeedsUpdate = /etc\n",
        );
        unit(&mut tree, "/opt/vendor/other.service", b"[Unit]\n");
        tree.link(
            "/etc/systemd/system/spaced.service",
            "/opt/vendor/other.service",
        )
        .expect("linked");
        unit(
            &mut tree,
            "/usr/lib/systemd/system/emptied.service",
            b"[Unit]\nConditionNeedsUpdate=\n",
        );
        unit(
            &mut tree,
            "/usr/lib/systemd/system/emptied.service.d/.hidden.conf",
            b"[Unit]\nConditionNeedsUpdate=/etc\n",
        );
        assert_eq!(
            made(&mut tree).expect("made"),
            made(&mut finished()).expect("made")
        );
        // A directory of another kind, of the units a target wants, names
        // no unit and masks none.
        let mut tree = finished();
        tree.link(
            "/etc/systemd/system/multi-user.target.wants/spaced.service",
            "/usr/lib/systemd/system/spaced.service",
        )
        .expect("linked");
        assert_eq!(
            made(&mut tree).expect("made"),
            made(&mut finished()).expect("made")
        );
        // A link is the unit it leads to, under that unit's name.
        let mut tree = finished();
        unit(
            &mut tree,
            "/opt/vendor/vendor.service",
            b"[Unit]\nConditionNeedsUpdate=/var\n",
        );
        tree.link(
            "/etc/systemd/system/alias.service",
            "/opt/vendor/vendor.service",
        )
        .expect("linked");
        assert!(matches!(
            made(&mut tree).expect_err("refused"),
            Error::Unknown { unit, path }
                if unit == "vendor.service" && path == "/etc/systemd/system/alias.service"
        ));
    }

    /// Verifies: REQ-BUILD-713. Technique: partition. Oracle: specification.
    #[test]
    fn an_account_systemd_sysusers_would_make_at_a_start_refuses_the_build() {
        let accounts = |tree: &mut Rootfs| {
            tree.write(
                "/etc/passwd",
                b"root:x:0:0:root:/root:/bin/sh\nmessagebus:x:100:101::/:/usr/sbin/nologin\n",
                0o644,
            )
            .expect("written");
            tree.write(
                "/etc/group",
                b"root:x:0:\nmessagebus:x:101:\naudio:x:29:messagebus,ghost\n",
                0o644,
            )
            .expect("written");
        };
        let sysusers = |tree: &mut Rootfs, path: &str, text: &str| {
            tree.write(path, text.as_bytes(), 0o644).expect("written");
        };
        // Every account made: users with their groups, a group, a member.
        let mut tree = finished();
        accounts(&mut tree);
        sysusers(
            &mut tree,
            "/usr/lib/sysusers.d/basic.conf",
            "# Made as the packages were installed.\n\
             u root 0 \"Super User\" /root\n\
             u messagebus - \"System Message Bus\"\n\
             g audio 29\n\
             m messagebus audio\n\
             r - 500-900\n",
        );
        made(&mut tree).expect("made");
        // One not made, in a file an earlier directory does not hide.
        for (line, account) in [
            ("u polkitd - \"User for polkitd\"", "polkitd"),
            ("u! systemd-network 998", "systemd-network"),
            ("g render", "render"),
            ("m root audio", "root"),
            // A member the group lists and the image has no user of.
            ("m ghost audio", "ghost"),
        ] {
            let mut tree = finished();
            accounts(&mut tree);
            sysusers(
                &mut tree,
                "/usr/lib/sysusers.d/more.conf",
                &format!("{line}\n"),
            );
            let refused = made(&mut tree).expect_err("refused");
            assert!(
                matches!(&refused, Error::AccountUnmade { path, line: 1, account: found }
                    if path == "/usr/lib/sysusers.d/more.conf" && found == account),
                "{refused:?}"
            );
            assert!(atomos_error::said(&refused).contains("systemd-sysusers would make"));
            // Masked by a link to `/dev/null` in `/etc`, it asks for nothing.
            tree.link("/etc/sysusers.d/more.conf", "/dev/null")
                .expect("linked");
            made(&mut tree).expect("made");
        }
        // A user whose id names its group gets none of its own name.
        let mut tree = finished();
        accounts(&mut tree);
        sysusers(
            &mut tree,
            "/usr/lib/sysusers.d/root.conf",
            "u root 0:0 \"Super User\"\n",
        );
        tree.write("/etc/group", b"wheel:x:0:\n", 0o644)
            .expect("written");
        made(&mut tree).expect("made");
        // A file of another kind beside them is no configuration.
        let mut tree = finished();
        sysusers(&mut tree, "/usr/lib/sysusers.d/README", "u polkitd -\n");
        made(&mut tree).expect("made");
        // A line it cannot read, and a name with a specifier, which only
        // systemd-sysusers resolves.
        for (text, why) in [
            ("x odd\n", "a line systemd-sysusers does not read"),
            ("u user-%m -\n", "a specifier"),
        ] {
            let mut tree = finished();
            sysusers(&mut tree, "/usr/lib/sysusers.d/odd.conf", text);
            let refused = made(&mut tree).expect_err("refused");
            assert!(
                matches!(&refused, Error::Unread { line: 1, why: found, .. } if found.starts_with(why)),
                "{refused:?}"
            );
        }
    }

    /// Verifies: REQ-BUILD-711. Technique: fault-injection. Oracle: specification.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays a tree as the package manager does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn a_file_the_tree_cannot_hold_is_said_as_the_tree_says_it() {
        let mut tree = Rootfs::payload();
        tree.write("/etc", b"a file, not a directory", 0o644)
            .expect("written");
        let refused = laid(&mut tree, "/etc/.updated", b"stamp").expect_err("refused");
        assert!(matches!(refused, Error::Tree(_)), "{refused:?}");
        laid(&mut tree, "/var/.updated", b"stamp").expect("laid");
        assert_eq!(tree.read("/var/.updated"), Some(&b"stamp"[..]));
    }

    /// Verifies: REQ-BUILD-713. Technique: partition. Oracle: specification.
    #[test]
    fn a_hardware_database_to_compile_at_a_start_refuses_the_build() {
        // The unit that compiles it, without the database udev's package
        // compiled: the image's systemd-hwdb compiles it in the build.
        let mut tree = finished();
        tree.remove(HARDWARE).expect("removed");
        made(&mut tree).expect("made");
        assert_eq!(tree.read(HARDWARE), Some(&b"/usr/bin/systemd-hwdb"[..]));
        // And without the program, or without what it compiles from, the
        // unit would compile it at a start: refused, naming both.
        for taken in ["/usr/bin/systemd-hwdb", "/usr/lib/udev/hwdb.d"] {
            let mut tree = finished();
            tree.remove(HARDWARE).expect("removed");
            tree.remove(taken).expect("removed");
            let building = Building::default();
            let refused = built(&mut tree, &building, None).expect_err("refused");
            assert!(
                matches!(&refused, Error::HardwareUnmade { path }
                    if path == "/usr/lib/systemd/system/systemd-hwdb-update.service"),
                "{refused:?}"
            );
            let said = atomos_error::said(&refused);
            assert!(
                said.contains("by the image's /usr/bin/systemd-hwdb from /usr/lib/udev/hwdb.d"),
                "{said}"
            );
            assert_eq!(
                building.seen.into_inner().expect("nothing else holds it"),
                [],
                "refused before any builder ran"
            );
        }
        // The database udev's package compiled, where the program is not:
        // kept as it is.
        let mut tree = finished();
        tree.remove("/usr/bin/systemd-hwdb").expect("removed");
        made(&mut tree).expect("made");
        assert_eq!(tree.read(HARDWARE), Some(&b"stale"[..]));
        for path in ["/etc/udev/hwdb.bin", "/etc/udev/hwdb.d/60-local.hwdb"] {
            let mut tree = finished();
            tree.write(path, b"data", 0o644).expect("written");
            let refused = made(&mut tree).expect_err("refused");
            assert!(
                matches!(&refused, Error::HardwareInEtc { path: found } if path.starts_with(found.as_str())),
                "{refused:?}"
            );
        }
        // An empty directory of them compiles nothing.
        let mut tree = finished();
        tree.directory(
            "/etc/udev/hwdb.d",
            0o755,
            atomos_modulekit::rootfs::Owner::ROOT,
        )
        .expect("made");
        made(&mut tree).expect("made");
    }

    /// Verifies: REQ-BUILD-713. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_hardware_database_the_builder_left_unmade_stops_the_build() {
        // udev's directory kept without any of its hardware descriptions:
        // the image's systemd-hwdb compiles nothing, takes away the
        // database udev's package compiled and exits 0. The build stops
        // after the builders, naming the unit, and lays no stamp.
        let without_descriptions = || {
            let mut tree = finished();
            tree.remove("/usr/lib/udev/hwdb.d/20-usb-vendor-model.hwdb")
                .expect("removed");
            tree
        };
        let mut tree = without_descriptions();
        let building = Building::default();
        let refused = built(&mut tree, &building, None).expect_err("refused");
        assert!(
            matches!(&refused, Error::HardwareLeftUnmade { path }
                if path == "/usr/lib/systemd/system/systemd-hwdb-update.service"),
            "{refused:?}"
        );
        let said = atomos_error::said(&refused);
        assert!(
            said.contains(
                "the image's /usr/bin/systemd-hwdb ran over /usr/lib/udev/hwdb.d in the build and \
                 left no /usr/lib/udev/hwdb.bin"
            ),
            "{said}"
        );
        assert_eq!(
            building
                .seen
                .into_inner()
                .expect("nothing else holds it")
                .len(),
            1,
            "refused after the builders ran"
        );
        assert!(!tree.exists(HARDWARE));
        assert!(!tree.exists(STAMPS[0]));
        // Without the unit, nothing would compile it at a start: the image
        // has no hardware database, and nothing waits for one.
        let mut tree = without_descriptions();
        tree.remove("/usr/lib/systemd/system/systemd-hwdb-update.service")
            .expect("removed");
        made(&mut tree).expect("made");
        assert!(!tree.exists(HARDWARE));
    }
}
