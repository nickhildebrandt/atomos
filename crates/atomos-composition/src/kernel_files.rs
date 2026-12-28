// SPDX-License-Identifier: Apache-2.0

//! The files the kernel's parameters and modules are realised into
//! (decision 0275 points 1 and 2; roadmap M3.138): a module instance's
//! [`Sysctl`](crate::resource::Sysctl) resources and its
//! [`KernelModule`](crate::resource::KernelModule) settings written into the
//! files the kernel is set by at boot, each directory read by its one
//! reader --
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
//! are realised a set at a time, each kind's entry in the registry
//! ([`crate::realisers`]) of that form (decision 0275 as amended on
//! 2026-12-28): the modules `realiser_sysctl` and `realiser_kmod` place
//! their kind's lines, and this module, which both reach and which reaches
//! neither, writes the files.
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

use atomos_objects::{KernelDirectory, NormalPath, Object, TreePath};

use crate::declaration::Resource;
use crate::realise::{Body, Entry, Instance, Patch, Refusal};
use crate::resource::Mode;

/// Where a resource's line goes, the object it decides, and the line: what
/// each kind's realiser makes of one of its resources.
pub(crate) struct Placed {
    /// The directory.
    pub(crate) directory: KernelDirectory,
    /// The object the line decides, by which a file orders its lines.
    pub(crate) object: Object,
    /// The line.
    pub(crate) line: String,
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

/// Where `instance`'s file of `directory` is.
fn path_of(directory: KernelDirectory, instance: &Instance) -> NormalPath {
    NormalPath::from(TreePath::built(directory.file(instance.name.text())))
}

/// The files `instance`'s `resources` of `kind` make, each placed by its
/// kind's realiser (`placed`), one a directory that takes any of them: its
/// [`header`], with the instance's reason, then a line for each, in the
/// order of their keys -- the parameters', the modules' names -- each once,
/// root's and `0644`; nothing at all for no resource, as an instance that
/// declares none in a directory has no file there.
///
/// # Errors
///
/// The refusal `placed` gives a resource, and [`Refusal::Unmet`] for two
/// different resources of one key, naming both: a file holds one value of
/// a key.
pub(crate) fn realised(
    instance: &Instance,
    resources: &[Resource],
    placed: fn(&Instance, &Resource) -> Result<Placed, Refusal>,
) -> Result<Patch, Refusal> {
    let mut files: BTreeMap<KernelDirectory, BTreeMap<Object, (&Resource, String)>> =
        BTreeMap::new();
    for resource in resources {
        let placed = placed(instance, resource)?;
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
