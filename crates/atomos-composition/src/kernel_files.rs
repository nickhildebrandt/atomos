// SPDX-License-Identifier: Apache-2.0

//! The kernel's parameters and modules, realised (decision 0275 points 1
//! and 2; roadmap M3.138): a module instance's [`Sysctl`] resources and
//! its [`KernelModule`] settings written into the files the kernel is set
//! by at boot, each directory read by its one reader --
//!
//! | Directory | Reader | A line |
//! |---|---|---|
//! | `/etc/sysctl.d` | `systemd-sysctl`, sysctl.d(5) | `<key> = <value>` |
//! | `/etc/modules-load.d` | `systemd-modules-load`, modules-load.d(5) | `<module>`, loaded |
//! | `/etc/modprobe.d` | `modprobe`, modprobe.d(5) | `options <module> <options>` |
//!
//! -- **one file a declaring instance and directory**, under the name the
//! instance gives it (the primitivesplan study's §11: a file a key was only
//! simpler to write), its lines in the order of their keys, so that a
//! file's bytes are a function of the set declared and never of the order
//! an instance declared in. A file's lines are the set, so the two kinds
//! are realised a set at a time ([`SetRealiser`], decision 0275 as amended
//! on 2026-12-28): [`KernelFiles`], registered by kind in
//! [`Realisers`](crate::realise::Realisers), the first of them.
//!
//! What a line cannot say is refused, never written: a resource of
//! another kind, two values of one key in one file, and a blocked module --
//! `blacklist` in modprobe.d(5) only keeps a module from loading for an
//! alias, and its `install` line runs a command through a shell, so that a
//! module is kept from loading however it is asked for only by the
//! kernel's command line (`module_blacklist=`, the command line's owner's
//! to write; roadmap M3.141).
//!
//! No file is read here and nothing is written: a realisation is a pure
//! function of the instance and its resources, and the caller lays the
//! [`Patch`] it returns.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::declaration::Resource;
use crate::name::ModuleName;
use crate::node::ResourceKind;
use crate::object::{Aspect, Object};
use crate::path::{NormalPath, TreePath};
use crate::realise::{Body, Entry, Instance, Patch, Refusal, SetRealiser, View};
use crate::resource::{KernelModule, Mode, Setting, Sysctl};

/// A directory whose files set the kernel at boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KernelDirectory {
    /// `/etc/sysctl.d`: the kernel's parameters, set by `systemd-sysctl`.
    Sysctl,
    /// `/etc/modules-load.d`: the modules `systemd-modules-load` loads.
    ModulesLoad,
    /// `/etc/modprobe.d`: the options `modprobe` gives a module as it
    /// loads it.
    Modprobe,
}

impl KernelDirectory {
    /// Every directory, once.
    pub const EVERY: [Self; 3] = [Self::Sysctl, Self::ModulesLoad, Self::Modprobe];

    /// Where it is in a tree.
    #[must_use]
    pub fn path(self) -> &'static str {
        match self {
            Self::Sysctl => "/etc/sysctl.d",
            Self::ModulesLoad => "/etc/modules-load.d",
            Self::Modprobe => "/etc/modprobe.d",
        }
    }

    /// Every directory of an image its reader reads files of its kind from,
    /// `/etc`'s first: the reader's search path (sysctl.d(5),
    /// modules-load.d(5), modprobe.d(5)), `/run` aside, which no image
    /// carries, and `/lib` beside `/usr/lib` for a tree whose `/lib` is no
    /// link. A file in any of them is one of the directory's.
    #[must_use]
    pub const fn searched(self) -> &'static [&'static str] {
        match self {
            Self::Sysctl => &[
                "/etc/sysctl.d",
                "/usr/local/lib/sysctl.d",
                "/usr/lib/sysctl.d",
                "/lib/sysctl.d",
            ],
            Self::ModulesLoad => &[
                "/etc/modules-load.d",
                "/usr/local/lib/modules-load.d",
                "/usr/lib/modules-load.d",
                "/lib/modules-load.d",
            ],
            Self::Modprobe => &[
                "/etc/modprobe.d",
                "/usr/local/lib/modprobe.d",
                "/usr/lib/modprobe.d",
                "/lib/modprobe.d",
            ],
        }
    }

    /// The files outside the directory its reader reads through a link a
    /// package puts there: Debian's `procps` links `99-sysctl.conf` to
    /// `/etc/sysctl.conf`, and `kmod` links `modules.conf` to
    /// `/etc/modules` -- a file of the directory under another name.
    #[must_use]
    pub const fn linked_in(self) -> &'static [&'static str] {
        match self {
            Self::Sysctl => &["/etc/sysctl.conf"],
            Self::ModulesLoad => &["/etc/modules"],
            Self::Modprobe => &[],
        }
    }

    /// The path of its file `name`: `<directory>/<name>.conf`, the one
    /// spelling of where an instance's file is, which a realisation writes
    /// and a step declares it writes.
    #[must_use]
    pub fn file(self, name: &str) -> String {
        format!("{}/{name}.conf", self.path())
    }
}

/// Where a resource's line goes, the object it decides, and the line.
struct Placed {
    /// The directory.
    directory: KernelDirectory,
    /// The object the line decides, by which a file orders its lines.
    object: Object,
    /// The line.
    line: String,
}

/// Where `resource`'s line goes, and what it is: a parameter's in
/// `sysctl.d`, a loaded module's in `modules-load.d`, a module's options'
/// in `modprobe.d`; none for a blocked module, which only the command line
/// keeps from loading, nor for a resource of any other kind.
fn placed(resource: &Resource) -> Option<Placed> {
    let module = |name: &ModuleName, aspect| Object::KernelModule {
        name: name.clone(),
        aspect,
    };
    Some(match resource {
        Resource::Sysctl(Sysctl { key, value }) => Placed {
            directory: KernelDirectory::Sysctl,
            object: Object::Sysctl(key.clone()),
            line: format!("{key} = {value}"),
        },
        Resource::KernelModule(KernelModule {
            name,
            setting: Setting::Load,
        }) => Placed {
            directory: KernelDirectory::ModulesLoad,
            object: module(name, Aspect::Presence),
            line: name.to_string(),
        },
        Resource::KernelModule(KernelModule {
            name,
            setting: Setting::Options(options),
        }) => Placed {
            directory: KernelDirectory::Modprobe,
            object: module(name, Aspect::Options),
            line: format!("options {name} {options}"),
        },
        _ => return None,
    })
}

/// The two lines a file atomos writes begins with, for a reader that takes
/// `#` as a comment: why it is there, and that a change of it lasts until
/// the next build alone.
#[must_use]
pub fn header(reason: &str) -> String {
    format!(
        "# Written by atomos: {reason}.\n\
         # Changes here are replaced on the next build; change the configuration instead.\n"
    )
}

/// The realisers of the kernel's settings, each of one kind and a set at a
/// time: an instance's [`Sysctl`] resources made into its file of
/// `sysctl.d`, and its [`KernelModule`] settings into its files of
/// `modules-load.d` and `modprobe.d`, each file named after the instance
/// ([`KernelDirectory::file`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KernelFiles {
    /// The kernel's parameters, [`ResourceKind::Sysctl`].
    Sysctl,
    /// The kernel's modules, [`ResourceKind::KernelModule`].
    Modules,
}

impl KernelFiles {
    /// Both, once.
    pub const EVERY: [Self; 2] = [Self::Sysctl, Self::Modules];

    /// The directories its files are in.
    fn directories(self) -> &'static [KernelDirectory] {
        match self {
            Self::Sysctl => &[KernelDirectory::Sysctl],
            Self::Modules => &[KernelDirectory::ModulesLoad, KernelDirectory::Modprobe],
        }
    }
}

/// Where `instance`'s file of `directory` is.
fn path_of(directory: KernelDirectory, instance: &Instance) -> NormalPath {
    NormalPath::from(TreePath::built(directory.file(instance.name.text())))
}

impl SetRealiser for KernelFiles {
    fn kind(&self) -> ResourceKind {
        match self {
            Self::Sysctl => ResourceKind::Sysctl,
            Self::Modules => ResourceKind::KernelModule,
        }
    }

    /// The files `resources` make, one a directory that takes any of them:
    /// its [`header`], with the instance's reason, then a line for each, in
    /// the order of their keys -- the parameters', the modules' names --
    /// each once, root's and `0644`; nothing at all for no resource, as an
    /// instance that declares none in a directory has no file there. It
    /// reads nothing.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unmet`] for a resource whose line is not one of its
    /// directories', naming it -- a blocked module, a resource of another
    /// kind -- and for two different resources of one key, naming both: a
    /// file holds one value of a key.
    fn realise(
        &self,
        instance: &Instance,
        resources: &[Resource],
        _: &mut dyn View,
    ) -> Result<Patch, Refusal> {
        let mut files: BTreeMap<KernelDirectory, BTreeMap<Object, (&Resource, String)>> =
            BTreeMap::new();
        for resource in resources {
            let Some(placed) =
                placed(resource).filter(|placed| self.directories().contains(&placed.directory))
            else {
                return Err(Refusal::Unmet(format!(
                    "{} is no line of {}'s {} files: {}",
                    resource.canonical(),
                    instance.name,
                    self.kind().word(),
                    if matches!(
                        resource,
                        Resource::KernelModule(KernelModule {
                            setting: Setting::Block,
                            ..
                        })
                    ) {
                        "a module is kept from loading however it is asked for by the kernel's \
                         command line alone (module_blacklist=)"
                    } else {
                        "its kind is another realiser's"
                    }
                )));
            };
            let lines = files.entry(placed.directory).or_default();
            if let Some((first, _)) = lines.get(&placed.object)
                && *first != resource
            {
                return Err(Refusal::Unmet(format!(
                    "{} holds one value of {}, and two are declared: {} and {}",
                    path_of(placed.directory, instance),
                    placed.object,
                    first.canonical(),
                    resource.canonical()
                )));
            }
            lines.insert(placed.object, (resource, placed.line));
        }
        files
            .into_iter()
            .try_fold(Patch::new(), |patch, (directory, lines)| {
                let mut text = header(instance.reason.text());
                for (_, line) in lines.values() {
                    let _ = writeln!(text, "{line}");
                }
                patch.with(
                    path_of(directory, instance),
                    Entry {
                        body: Body::File(text.into_bytes()),
                        mode: Mode::READ_BY_ALL,
                        uid: 0,
                        gid: 0,
                    },
                )
            })
    }
}
