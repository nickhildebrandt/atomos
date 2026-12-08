// SPDX-License-Identifier: Apache-2.0

//! What a finished image must not contain.
//!
//! Asked of the tree, once, after every step has run and before anything is
//! packed — which is the only place the question can be answered at all. A
//! module sees the part of the image it wrote; the assertion daemon sees a
//! *running* machine, where the same file may be something the machine made for
//! itself. In between there is exactly one moment at which "this is what will
//! ship" is a true statement, and this is it.
//!
//! ## Seven rules
//!
//! **Private key material.** A private key inside the image is the same private key on
//! every machine built from that configuration, which is the fault the `ssh`
//! module takes the packaged host keys out again to avoid, which
//! `keys: [generate]` hands to the operator instead of writing down
//! ([decision 0013](../../../docs/decisions/0013-generated-key-material.md)),
//! and which the vault exists so that nobody has to commit.
//!
//! Each of those is a rule somebody has to keep. This is the one place that
//! notices when one of them was not kept — including by a package that ships an
//! example key, or by a `files:` copy that was never meant to be in a build.
//!
//! **A machine's identity.** `/etc/machine-id` is emptied after every package
//! run, because a maintainer script that ran `systemd-machine-id-setup` made one
//! for a sandbox — and D-Bus keeps the same thing in a second file that no
//! package owns, which is how a fleet of machines came to agree about something
//! each of them is supposed to decide for itself. Both are handled in the
//! `identity` module; this is what notices when a third file turns up.
//!
//! **Anything anybody may write to.** A file or directory with the world-write
//! bit is a file any account on the machine can replace — a configuration
//! somebody else decides, or a binary somebody else provides. The three places
//! where it is correct are the shared temporary directories, and they say so
//! with the sticky bit: `/tmp`, `/var/tmp` and `/dev/shm` are `1777`, which
//! means anybody may create and only the owner may remove. Without the sticky
//! bit there is no such argument.
//!
//! **A unit in a packaged unit's place.** A unit file in `/etc/systemd/system`
//! takes the place of the unit of the same name a package shipped under
//! `/usr/lib/systemd/system`, or of the name a packaged unit is known by as an
//! alias -- and what the package meant to start quietly stops being started. A
//! module can only ask about the packages installed before it; the package
//! that ships the unit may come later. Here every package is in.
//!
//! **A log of its own.** Everything an atomos machine runs logs to the journal
//! (the owner's rule, 2026-10-17): no log daemon beside it and nothing that
//! rotates log files nobody should be writing. Neither is in Debian's minimal
//! system, so one that is here came with a package somebody asked for --
//! which is named, since that is the line to change. Debian says what a log
//! daemon is: every one provides `system-log-daemon`.
//!
//! **A service that starts what the image does not have.** A unit written for
//! this machine starts a program by its path, and a path nothing in the tree
//! is at -- a package nobody asked for, a file never copied in -- is a service
//! that fails every time it is started, said by nothing until the machine
//! boots. A module writes its unit before every package is in, and a `files:`
//! copy may bring the program after it; here everything is in.
//!
//! **An owner the image does not define** (M15.6). Every file belongs to root
//! or to an account and a group `/etc/passwd` and `/etc/group` define: an id
//! nobody has is given to whoever is made with it later, an account a package
//! adds in an update among them. The build sandbox keeps owners as data
//! (decision 0050), and this is the check that what it kept is whom the image
//! knows -- and that its record of them, `user.atomos.owner`, stayed in its
//! own tree. The one place owners are not accounts is Podman's store, whose
//! files are a container's own ids moved into a range of the machine's.
//!
//! **It refuses rather than warns.** §12: an image that carries a secret is not
//! an image to ship with a note attached.

use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::{Content, Owner};

/// What the beginning of a private key looks like, whoever wrote it.
///
/// PEM, OpenSSH's own format and PKCS#8 all say it in the first line, and all
/// three end the line this way. Spelled here as well as in the assertion
/// daemon, because the two run on opposite sides of a build and share no crate
/// (§5) — and because a check that depended on the daemon being installed would
/// not be a check on a shipped image.
const PRIVATE_KEY: &str = "PRIVATE KEY-----";

/// How much of a file says whether it is text: a binary has a NUL byte in its
/// beginning, and a key in text form has none anywhere.
const ENOUGH: usize = 256;

/// Whether a file holds a private key in a text form keys are kept in.
///
/// A text file is read whole, a line at a time, for a line that opens a key —
/// `-----BEGIN ... PRIVATE KEY-----` — because that is where the key in a
/// bundle is: after the certificates, not at the top. A line that only
/// mentions those words, a script looking for them, does not open one. A
/// binary is asked about its beginning alone: a library that reads keys
/// carries the same words as a constant, and that is not a key.
fn holds_a_private_key(contents: &[u8]) -> bool {
    let beginning = &contents[..contents.len().min(ENOUGH)];
    if beginning.contains(&0) {
        return String::from_utf8_lossy(beginning).contains(PRIVATE_KEY);
    }
    // Almost no text says the words at all, and asking whether it does is a
    // search the processor makes many bytes at a time; a line at a time is
    // for the text that does. Text that is not UTF-8 is read the long way.
    if let Ok(text) = std::str::from_utf8(contents)
        && !text.contains(PRIVATE_KEY)
    {
        return false;
    }
    contents.split(|byte| *byte == b'\n').any(|line| {
        let line = line.trim_ascii();
        line.starts_with(b"-----BEGIN ") && line.ends_with(PRIVATE_KEY.as_bytes())
    })
}

/// Where a machine writes down who it is.
///
/// Neither may travel. The first is systemd's and is emptied after every
/// package run; the second is D-Bus's, belongs to no package, and is made by a
/// maintainer script — in the sandbox, once, for every machine built from that
/// configuration. A link is fine: it carries no identity, and what it points at
/// is written on the first boot.
const AN_IDENTITY: &[&str] = &["etc/machine-id", "var/lib/dbus/machine-id"];

/// What a log daemon provides, as Debian names it: every one provides both.
const A_LOG_DAEMON: &[&str] = &["system-log-daemon", "linux-kernel-log-daemon"];

/// The program that rotates log files.
const ROTATES_LOGS: &str = "logrotate";

/// Where dpkg says what is installed.
const INSTALLED: &str = "/var/lib/dpkg/status";

/// The image carries something it must not.
#[derive(Debug, thiserror::Error)]
pub enum Carries {
    /// A private key.
    #[error(
        "{path:?} in the finished image looks like private key material, and an image that \
         carries one carries it to every machine built from this configuration. If a package \
         shipped it, remove it in a step; if it is a secret this machine needs, it belongs in \
         the vault; if it is somebody's own key, `keys: [generate]` hands the private half to the \
         operator instead"
    )]
    Secret {
        /// The path, as the image keys it.
        path: String,
    },

    /// A path anybody on the machine may write to.
    #[error(
        "{path:?} in the finished image is writable by anybody ({mode:o}), so any account on \
         the machine can replace it. A shared temporary directory says so with the sticky bit \
         -- 1777, where anybody may create and only the owner may remove -- and everything \
         else with this bit is a file somebody other than this configuration decides"
    )]
    Writable {
        /// The path, as the image keys it.
        path: String,
        /// The mode it has.
        mode: u32,
    },

    /// A unit written in place of one a package shipped.
    #[error(
        "{path:?} in the finished image takes the place of the {unit} a package installed, \
         which would quietly stop being started. Give the service a name of its own"
    )]
    InPlaceOf {
        /// The unit written, as the image keys it.
        path: String,
        /// The packaged unit, or the alias, it takes the place of.
        unit: String,
    },

    /// A log daemon, or log rotation, beside the journal.
    #[error(
        "the finished image holds {package}, {what}{wanted}, and an atomos machine logs \
         everything to the journal, with no log daemon and no log rotation beside it. Take \
         {remedy} out of `packages`",
        wanted = wanted_by.as_ref().map_or_default(|by| format!(", which {by} depends on")),
        remedy = wanted_by.as_deref().unwrap_or(package),
    )]
    OwnLog {
        /// The package.
        package: String,
        /// What it is.
        what: &'static str,
        /// The installed package that depends on it, if one does.
        wanted_by: Option<String>,
    },

    /// A service that starts a program the image does not have.
    #[error(
        "{unit:?} in the finished image starts {program}, {why}, so the service fails every \
         time it is started. A program a service runs comes from a package in `packages`, or \
         from a file in `files`"
    )]
    Unstartable {
        /// The unit, or the drop-in, as the image keys it.
        unit: String,
        /// The program, as the unit names it.
        program: String,
        /// What is wrong with it.
        why: &'static str,
    },

    /// A file that belongs to an id the image gives nobody.
    #[error(
        "{path:?} in the finished image belongs to {what} {id}, which the image's /etc/{table} \
         does not define: the account or group made with that id later would be given it. A \
         file belongs to root or to an account or group the image defines -- a package's own, \
         made by its scripts, or one `users` declares"
    )]
    Unowned {
        /// The path, as the image keys it.
        path: String,
        /// `user` or `group`.
        what: &'static str,
        /// The id.
        id: u32,
        /// `passwd` or `group`.
        table: &'static str,
    },

    /// The build sandbox's record of an owner, left on a file.
    #[error(
        "{path:?} in the finished image carries {attribute}, the build sandbox's record of the \
         file's owner, which belongs to the sandbox's own tree and never to an image: the owner \
         it records may not be the one the image gives the file. This is a fault in atomos, \
         not in the configuration"
    )]
    OwnerRecord {
        /// The path, as the image keys it.
        path: String,
        /// The attribute's name.
        attribute: &'static str,
    },

    /// An identity the build machine or its sandbox decided.
    #[error(
        "{path:?} in the finished image says who this machine is, and it was written where the \
         image was built -- so every machine built from this configuration would be that same \
         one. {remedy}"
    )]
    Identity {
        /// The path, as the image keys it.
        path: String,
        /// What to do about it, which for the file the machine writes for
        /// itself is not to point it at itself.
        remedy: &'static str,
    },
}

/// Look through the finished tree for what must not be in it.
///
/// # Errors
///
/// [`Carries`], naming the first such file. The first rather than all of them:
/// the second is nearly always the same mistake, and a build that stops says
/// what to do about one thing.
pub fn fit_to_ship(image: &Rootfs) -> Result<(), Carries> {
    let first_key = first_holding_a_private_key(image);
    for (path, entry) in image.entries() {
        // A link's mode is meaningless -- every symbolic link is 0777 and the
        // kernel reads the permissions of what it points at -- so the question
        // is asked of the things that have one.
        let has_a_mode = matches!(
            entry.content,
            Content::Directory | Content::File(_) | Content::HardLink(_)
        );
        // World-writable is right for one thing: a shared temporary
        // directory, where the sticky bit lets anybody create and only the
        // owner remove. On a file the bit means nothing of the kind.
        let shared = matches!(entry.content, Content::Directory) && entry.mode & 0o1000 != 0;
        if has_a_mode && entry.mode & 0o002 != 0 && !shared {
            return Err(Carries::Writable {
                path: format!("/{path}"),
                mode: entry.mode,
            });
        }

        let Content::File(contents) = &entry.content else {
            continue;
        };
        if AN_IDENTITY.contains(&path.as_str()) && !contents.trim_ascii().is_empty() {
            return Err(Carries::Identity {
                path: format!("/{path}"),
                remedy: if path == "etc/machine-id" {
                    "Empty it: an empty one is how systemd is told to make the machine's own on \
                     its first boot"
                } else {
                    "Empty it, or point it at \"/etc/machine-id\", which the machine writes on \
                     its first boot"
                },
            });
        }
        if first_key == Some(path) {
            return Err(Carries::Secret {
                path: format!("/{path}"),
            });
        }
    }
    every_owner_is_defined(image)?;
    no_unit_in_a_packaged_ones_place(image)?;
    no_log_of_its_own(image)?;
    every_service_starts_what_the_image_has(image)
}

/// The first file, in path order, that holds a private key.
///
/// Every file read on every core, because reading every file is what this
/// costs and each is a question of its own; the files in order, so that which
/// one is named does not depend on which core got there first.
fn first_holding_a_private_key(image: &Rootfs) -> Option<&String> {
    let files: Vec<(&String, &[u8])> = image
        .entries()
        .iter()
        .filter_map(|(path, entry)| match &entry.content {
            Content::File(contents) => Some((path, contents.as_slice())),
            _ => None,
        })
        .collect();
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let share = files.len().div_ceil(cores).max(1);
    std::thread::scope(|scope| {
        let found: Vec<_> = files
            .chunks(share)
            .map(|files| {
                scope.spawn(move || {
                    files
                        .iter()
                        .find(|(_, contents)| holds_a_private_key(contents))
                        .map(|(path, _)| *path)
                })
            })
            .collect();
        // The shares are in path order, so the first that found one has the
        // first there is. A share that panicked is not one that found
        // nothing, so its panic goes on.
        found.into_iter().find_map(|share| {
            share
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
    })
}

/// Whether a path is in the store the build bakes a machine's container
/// images into. Their files belong to a container's own ids: those of a
/// layer as it was pulled, below [`IDS`], and those of a layer moved into a
/// range of the machine's that no account is ([`MOVED_TO`]) -- the one place
/// an image's owners are not its accounts. Podman's own store, under `/var`,
/// is memory on the machine, and empty in the image.
///
/// [`IDS`]: atomos_config::schema::containers::IDS
/// [`MOVED_TO`]: atomos_config::schema::containers::MOVED_TO
fn in_the_baked_store(path: &str) -> bool {
    let store = atomos_config::schema::containers::STORE.trim_start_matches('/');
    path.strip_prefix(store)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether an id is one a container's file in the baked store may have.
fn a_container_s(id: u32) -> bool {
    use atomos_config::schema::containers::{IDS, MOVED_TO};
    id < IDS || MOVED_TO.contains(&id)
}

/// The ids a table of the image's -- `etc/passwd`, `etc/group` -- defines:
/// the third field of each line.
fn defined(image: &Rootfs, table: &str) -> std::collections::BTreeSet<u32> {
    // From the entries as they are: an audit is not a step, and what it reads
    // is no step's input.
    let text = match image.entries().get(table).map(|entry| &entry.content) {
        Some(Content::File(contents)) => Some(String::from_utf8_lossy(contents)),
        _ => None,
    };
    text.map_or_default(|text| {
        text.lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split(':').nth(2)?.parse().ok())
            .collect()
    })
}

/// The integrity rules after the build's runs (M15.6): every owner a file
/// carries is root or an account or group the image defines, and no file
/// carries the sandbox's record of an owner -- which the sandbox keeps in
/// its own tree, and which on an image would be an owner never applied.
fn every_owner_is_defined(image: &Rootfs) -> Result<(), Carries> {
    let users = defined(image, "etc/passwd");
    let groups = defined(image, "etc/group");
    for (path, entry) in image.entries() {
        if entry.xattrs.contains_key(crate::sandbox::owners::ATTRIBUTE) {
            return Err(Carries::OwnerRecord {
                path: format!("/{path}"),
                attribute: crate::sandbox::owners::ATTRIBUTE,
            });
        }
        let Owner { uid, gid } = entry.owner;
        let stored = in_the_baked_store(path);
        if stored && a_container_s(uid) && a_container_s(gid) {
            continue;
        }
        if uid != 0 && !users.contains(&uid) {
            return Err(Carries::Unowned {
                path: format!("/{path}"),
                what: "user",
                id: uid,
                table: "passwd",
            });
        }
        if gid != 0 && !groups.contains(&gid) {
            return Err(Carries::Unowned {
                path: format!("/{path}"),
                what: "group",
                id: gid,
                table: "group",
            });
        }
    }
    Ok(())
}

/// Where systemd reads the units written for this machine, and where the units
/// packages ship: systemd's own directories, not any module's.
const WRITTEN: &str = "etc/systemd/system/";
const SHIPPED: &str = "usr/lib/systemd/system/";

/// The fourth rule: no unit file written for this machine under a name a
/// package's unit has, as its file or as an alias.
fn no_unit_in_a_packaged_ones_place(image: &Rootfs) -> Result<(), Carries> {
    let directly_in = |path: &'_ str, directory: &str| -> Option<String> {
        path.strip_prefix(directory)
            .filter(|name| !name.contains('/'))
            .map(str::to_owned)
    };
    let mut shipped = std::collections::BTreeSet::new();
    for (path, entry) in image.entries() {
        let Some(name) = directly_in(path, SHIPPED) else {
            continue;
        };
        if let Content::File(contents) = &entry.content {
            for line in String::from_utf8_lossy(contents).lines() {
                if let Some(aliases) = line.trim().strip_prefix("Alias=") {
                    shipped.extend(aliases.split_whitespace().map(str::to_owned));
                }
            }
        }
        shipped.insert(name);
    }
    for (path, entry) in image.entries() {
        // A link there is what enabling makes, and an alias is a link too:
        // only a unit file of its own takes a place.
        if !matches!(entry.content, Content::File(_) | Content::HardLink(_)) {
            continue;
        }
        if let Some(name) = directly_in(path, WRITTEN)
            && shipped.contains(&name)
        {
            return Err(Carries::InPlaceOf {
                path: format!("/{path}"),
                unit: name,
            });
        }
    }
    Ok(())
}

/// The lines of a unit that start a program.
const STARTS: &[&str] = &[
    "ExecCondition",
    "ExecStartPre",
    "ExecStart",
    "ExecStartPost",
    "ExecReload",
    "ExecStop",
    "ExecStopPost",
];

/// Where systemd looks for a program a unit names without a path.
const SEARCHED: &[&str] = &[
    "usr/local/sbin",
    "usr/local/bin",
    "usr/sbin",
    "usr/bin",
    "sbin",
    "bin",
];

/// The sixth rule: every service written for this machine, and every
/// drop-in over one, starts programs the image has -- found through every
/// link on the way, as the kernel finds them, a file that may be run.
fn every_service_starts_what_the_image_has(image: &Rootfs) -> Result<(), Carries> {
    let entries = image.entries();
    for (path, entry) in entries {
        let Some(name) = path.strip_prefix(WRITTEN) else {
            continue;
        };
        let a_service = match name.split_once('/') {
            None => name.ends_with(".service"),
            Some((unit, file)) => {
                unit.ends_with(".service.d")
                    && !file.contains('/')
                    && std::path::Path::new(file)
                        .extension()
                        .is_some_and(|extension| extension == "conf")
            }
        };
        let Content::File(contents) = &entry.content else {
            continue;
        };
        if !a_service {
            continue;
        }
        for program in String::from_utf8_lossy(contents)
            .lines()
            .filter_map(started)
        {
            let found = if program.starts_with('/') {
                crate::deliver::followed(entries, program)
            } else {
                SEARCHED.iter().find_map(|directory| {
                    crate::deliver::followed(entries, &format!("{directory}/{program}"))
                })
            };
            let why = match found {
                None => "which the image does not have",
                Some((at, ..)) if entries.get(&at).is_some_and(|it| it.mode & 0o111 == 0) => {
                    "which is not executable"
                }
                Some(_) => continue,
            };
            return Err(Carries::Unstartable {
                unit: format!("/{path}"),
                program: program.to_owned(),
                why,
            });
        }
    }
    Ok(())
}

/// The program a line of a unit starts, where the build can look for it:
/// not a specifier or a variable, which only systemd resolves on the
/// machine; not a line a shell runs, whose first word may be the shell's
/// own; and not the empty value that takes back what a unit below said.
fn started(line: &str) -> Option<&str> {
    let (key, value) = line.split_once('=')?;
    if !STARTS.contains(&key.trim()) {
        return None;
    }
    // What systemd reads before the path: whether a failure counts, what
    // the process is called, with whose privileges it runs, and whether a
    // shell runs it.
    let value = value.trim_start();
    let path = value.trim_start_matches(['-', '@', '+', '!', ':', '|']);
    if value[..value.len() - path.len()].contains('|') {
        return None;
    }
    let program = path.split_ascii_whitespace().next()?;
    (!program.contains(['%', '$', '"', '\''])).then_some(program)
}

/// One package as dpkg's status file has it: its fields, by name.
struct Package<'a>(Vec<(&'a str, String)>);

impl<'a> Package<'a> {
    /// Every package in a status file, a paragraph each, a line that starts
    /// with a space continuing the field above it.
    fn all(status: &'a str) -> Vec<Self> {
        status
            .split("\n\n")
            .map(|paragraph| {
                let mut fields: Vec<(&str, String)> = Vec::new();
                for line in paragraph.lines() {
                    if line.starts_with([' ', '\t']) {
                        if let Some((_, value)) = fields.last_mut() {
                            value.push(' ');
                            value.push_str(line.trim());
                        }
                    } else if let Some((name, value)) = line.split_once(':') {
                        fields.push((name, value.trim().to_owned()));
                    }
                }
                Self(fields)
            })
            .collect()
    }

    fn field(&self, name: &str) -> &str {
        self.0
            .iter()
            .find(|(field, _)| field.eq_ignore_ascii_case(name))
            .map_or("", |(_, value)| value.as_str())
    }

    fn name(&self) -> &str {
        self.field("Package")
    }

    /// Installed, rather than removed with its configuration kept.
    fn installed(&self) -> bool {
        self.field("Status").ends_with(" installed")
    }

    /// The names in a list of relations -- `a (>= 1), b:any | c` -- without
    /// versions, architectures or which alternative is which.
    fn names_in(&self, field: &str) -> Vec<&str> {
        self.field(field)
            .split([',', '|'])
            .filter_map(|relation| relation.split_whitespace().next())
            .map(|name| name.split(':').next().unwrap_or(name))
            .filter(|name| !name.is_empty())
            .collect()
    }

    fn depends_on(&self, names: &[&str]) -> bool {
        ["Pre-Depends", "Depends"]
            .iter()
            .any(|field| self.names_in(field).iter().any(|name| names.contains(name)))
    }
}

/// The fifth rule: nothing that keeps a log of its own beside the journal.
fn no_log_of_its_own(image: &Rootfs) -> Result<(), Carries> {
    let Some(status) = image.read(INSTALLED) else {
        return Ok(());
    };
    let status = String::from_utf8_lossy(status);
    let installed: Vec<Package<'_>> = Package::all(&status)
        .into_iter()
        .filter(Package::installed)
        .collect();
    for package in &installed {
        let provides = package.names_in("Provides");
        let what = if package.name() == ROTATES_LOGS {
            "which rotates log files"
        } else if provides.iter().any(|name| A_LOG_DAEMON.contains(name)) {
            "a log daemon"
        } else {
            continue;
        };
        let mut known_as = provides;
        known_as.push(package.name());
        let wanted_by = installed
            .iter()
            .find(|other| other.name() != package.name() && other.depends_on(&known_as))
            .map(|other| other.name().to_owned());
        return Err(Carries::OwnLog {
            package: package.name().to_owned(),
            what,
            wanted_by,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_status_paragraph_is_read_as_dpkg_writes_it() {
        let all = super::Package::all(
            " a continuation before any field\n\
             Package: curl\n\
             Description: a tool\n \
             to fetch\n\
             a line that is no field\n\
             Status: install ok installed\n\
             \n\
             Package: wget\n",
        );
        assert_eq!(all.len(), 2);
        // A continuation goes on the field above it; with none above, and a
        // line with no name, nothing is made of it.
        assert_eq!(
            all[0].0,
            [
                ("Package", "curl".to_owned()),
                ("Description", "a tool to fetch".to_owned()),
                ("Status", "install ok installed".to_owned()),
            ]
        );
        assert_eq!(all[0].field("status"), "install ok installed");
        assert_eq!(all[1].name(), "wget");
        assert_eq!(all[1].field("Status"), "");
    }
}
