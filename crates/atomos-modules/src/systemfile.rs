// SPDX-License-Identifier: Apache-2.0

//! `system-file` — the one place a system configuration file is written.
//!
//! The first of the base modules [§5a] asks for, and the one every other
//! module writing into `/etc` goes through. It exists so that the conventions
//! this project settled once apply everywhere without anybody remembering
//! them:
//!
//! - **Where a program reads a directory of fragments, the fragment is what
//!   gets written**, and the package's own file stays as it was:
//!   `/etc/unbound/atomos.d/`, `/etc/NetworkManager/conf.d/` -- and in the
//!   directories the kernel is set by at boot (`sysctl.d`, `modules-load.d`,
//!   `modprobe.d`), the kernel settings' realisers' file ([`install_kernel`]),
//!   never text: the tree refuses any other there. Where it reads one file
//!   and nothing beside it — `/etc/nftables.conf`, `/etc/locale.gen` — or
//!   where the package's file says what a fragment cannot take back, as
//!   Unbound's tracks the root's keys by RFC 5011 and OpenSSH's starts its
//!   SFTP subsystem through the account's shell, that file is
//!   configuration, and
//!   §12a makes it ours to rewrite entirely. An image is rebuilt rather than upgraded, so no package
//!   upgrade fights over it later, and a package step later in the same build
//!   that rewrote it stops the build — unless the module that wrote it said
//!   it expects that, in its `replaceable` list.
//! - **A file that describes the system is `0644`, owned by `root`.** Not
//!   because those are safe defaults but because they are the *only* ones
//!   here: a system file that is group-writable is a system file somebody else
//!   can change.
//! - **A secret is not a system file.** Anything that needs different
//!   permissions needs a different module, and there is no argument here that
//!   would give it to it.
//!
//! A module that wrote its own file could forget any of these. A module that
//! calls this one cannot, because there is no argument for them.
//!
//! [§5a]: ../../../CONTRIBUTING.md

use atomos_composition::realise::{Instance, Nothing};
use atomos_composition::realisers::Realisers;
use atomos_composition::resource::{
    Content, File, KernelModule, Mode, Owner, Setting, Sysctl, Value,
};
use atomos_composition::{Resource, ResourceKind};
use atomos_config::schema::{TMPFILES_DIRECTORIES, USER_TMPFILES_DIRECTORIES};
use atomos_modulekit::declare::{Base, Declarations, Framing};
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::rootfs::{Entry, KernelGrant, Rootfs};
use atomos_objects::{DropInTarget, Line, ModuleName, Name, NormalPath, SysctlKey};

/// The mode every system file has.
///
/// Not a default. A system file that is group-writable is a system file
/// somebody else can change, and a file that is not world-readable is one a
/// service running as its own user cannot read — which is the arrangement
/// every service here uses (§12).
const MODE: u16 = Mode::READ_BY_ALL.bits();

/// A system file declared by [`system_file`]: what another resource names
/// it by. Its field is private, so only [`system_file`] makes one, and
/// holding one proves the file was declared (the primitivesplan review's
/// finding B3).
///
/// What it names is read through it ...
///
/// ```
/// # fn named(file: &atomos_modules::systemfile::FileRef) -> &atomos_objects::NormalPath {
/// file.path()
/// # }
/// ```
///
/// ... but no code outside its module makes one:
///
/// ```compile_fail
/// # fn forged(path: atomos_objects::NormalPath) -> atomos_modules::systemfile::FileRef {
/// atomos_modules::systemfile::FileRef { path }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRef {
    /// Where it is.
    path: NormalPath,
}

impl FileRef {
    /// Where it is.
    #[must_use]
    pub fn path(&self) -> &NormalPath {
        &self.path
    }
}

/// Declare the system file at `path` holding `content`, for the module
/// whose declarations `out` gathers: `0644`, owned by `root`, as every
/// system file is, through this module's frame.
///
/// A path where systemd reads units, their links or drop-ins is no system
/// file's: a unit, a drop-in and an enablement are resources of kinds of
/// their own, each its realiser's (roadmap M3.142; Q-099), so that the
/// claims on a unit's directives are derived and no plain file writes
/// past them.
///
/// # Errors
///
/// [`Error::Unsupported`] for a path in systemd's directories
/// (`atomos_objects::in_systemd_s_directories`) or a drop-in
/// directory of systemd's configuration or of a udev link file
/// ([`DropInTarget::holding`]), and where the vocabulary refuses this
/// module's own owner, which it takes as it is written.
pub fn system_file(
    out: &mut Declarations<'_>,
    path: NormalPath,
    content: Content,
) -> Result<FileRef, Error> {
    if atomos_objects::in_systemd_s_directories(path.text())
        || DropInTarget::holding(&path).is_some()
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{path} is where systemd reads units, their links or drop-ins from: declare a \
                 unit, a drop-in or an enablement, each a resource of its own kind, never a \
                 plain file there"
            ),
        });
    }
    let root = Name::read("root").map_err(Error::vocabulary(ID, "the owner root"))?;
    let mode = Mode::READ_BY_ALL;
    out.within(&FRAMING, None, |out| {
        out.declare(Resource::File(File {
            path: path.clone(),
            content,
            mode,
            owner: Owner {
                user: root.clone(),
                group: root,
            },
            replaces: false,
        }));
        Ok(FileRef { path })
    })
}

/// The system file at `path` holding `contents` under the two lines of its
/// header (`because`), `0644` and `root`'s as every system file is, as the
/// resource it is -- a whole file of lines -- saying `replaces` where it
/// takes the place of a file a package ships (decision 0275 point 5 (b)):
/// what [`lay`] realises.
///
/// # Errors
///
/// [`Error::Unsupported`] naming `module` for a path or a line the
/// vocabulary refuses.
pub fn whole(
    module: ModuleId,
    path: &str,
    contents: &str,
    because: &str,
    replaces: bool,
) -> Result<Resource, Error> {
    let root = Name::read("root").map_err(Error::vocabulary(module, "the owner root"))?;
    let text = headed(&SystemFile {
        path: path.to_owned(),
        contents: contents.to_owned(),
        because: because.to_owned(),
    });
    let lines = text
        .strip_suffix('\n')
        .unwrap_or(&text)
        .split('\n')
        .map(|line| {
            Line::read(line)
                .map(Value::text)
                .map_err(Error::vocabulary(module, "a line of a system file"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Resource::File(File {
        path: NormalPath::read(path).map_err(Error::vocabulary(module, "a system file's path"))?,
        content: Content::Lines(lines),
        mode: Mode::READ_BY_ALL,
        owner: Owner {
            user: root.clone(),
            group: root,
        },
        replaces,
    }))
}

/// Lay the file, directory or link `resource`, as `module` declares it,
/// by the build's realiser of its kind ([`Realisers::realise`]): the one
/// way a declared resource of these kinds enters a tree
/// ([`Rootfs::lay`]), refused in a place another kind keeps -- a directory
/// of units, of the kernel's settings, of tmpfiles lines, of PAM's stacks --
/// naming the kind to declare instead.
///
/// Until the engine's executor realises what modules declare (roadmap
/// M15.79), a module's step asks here through a view of nothing
/// ([`Nothing`]): a file of lines, a directory and a link that are `root`'s
/// read nothing.
///
/// # Errors
///
/// [`Error::Unsupported`] naming `module` for what the realiser refuses,
/// and [`Error::Tree`] naming the paths.
pub fn lay(rootfs: &mut Rootfs, module: ModuleId, resource: &Resource) -> Result<(), Error> {
    let realised = Realisers::built()
        .realise(resource, &mut Nothing)
        .map_err(|refusal| Error::Unsupported {
            module,
            problem: atomos_error::said(&refusal),
        })?;
    rootfs.lay(&realised.patch).map_err(|source| {
        Error::tree(
            module,
            format!(
                "writing {}",
                realised
                    .patch
                    .entries()
                    .keys()
                    .map(NormalPath::text)
                    .collect::<Vec<_>>()
                    .join(" and ")
            ),
            source,
        )
    })
}

/// What frames this module's declarations for its callers: no other code
/// names it ([`Framing`]). It owns the kinds of the tree's plain entries,
/// so that no module declares a file, a directory or a link but through
/// this module's constructors, which refuse one where systemd reads units,
/// their links or drop-ins (REQ-RESOURCE-55).
static FRAMING: Framing = Framing::owning(
    ID,
    &[
        ResourceKind::File,
        ResourceKind::Directory,
        ResourceKind::Link,
    ],
);

/// This module as a base module, for a registry ([`Base`]): what lets
/// its constructor frame what it declares. It hands out no framing --
/// a registry holds it, and only this module's code frames by it.
#[must_use]
pub fn base() -> Base {
    Base::new(&FRAMING)
}

/// What a caller asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemFile {
    /// Where it goes, absolute inside the image.
    pub path: String,
    /// What goes in it.
    pub contents: String,
    /// Why, in one line, for the build log and for whoever reads the image.
    pub because: String,
}

/// Write a system file, through the conventions.
///
/// The interface other modules call (§5a): typed, and with no argument for
/// anything this module decides.
///
/// A file in one of systemd's directories is not one of these: it is a unit
/// or a unit's drop-in, which only the unit builder renders and writes
/// (`install_unit`), and the tree refuses it to every other writer. Nor is
/// a file in a directory the kernel is set by at boot: its lines are kernel
/// parameters and modules' settings, which only their realisers make
/// ([`install_kernel`]), and the tree refuses it alike. Nor is a file in a
/// directory `systemd-tmpfiles` reads: its lines are written by
/// [`crate::tmpfiles`] alone, for a place in memory.
///
/// # Errors
///
/// [`Error::Unsupported`] for a path in a `tmpfiles.d` directory, and
/// [`Error::Tree`] naming the path: for one in systemd's directories or
/// the kernel's, the tree's [`atomos_modulekit::rootfs::Error::Reserved`].
pub fn install(rootfs: &mut Rootfs, file: &SystemFile) -> Result<(), Error> {
    not_tmpfiles(&file.path, &file.because)?;
    put(rootfs, file, headed(file))
}

/// Write a `tmpfiles.d` file: [`install`] for the one writer of their
/// lines, whose [`crate::tmpfiles::Writer`] only it makes.
///
/// # Errors
///
/// [`Error::Tree`] naming the path.
pub(crate) fn install_tmpfiles(
    rootfs: &mut Rootfs,
    file: &SystemFile,
    _: crate::tmpfiles::Writer,
) -> Result<(), Error> {
    put(rootfs, file, headed(file))
}

/// Write the kernel parameters, or the loaded modules and modules'
/// options, `module`'s instance `name` declares: the one way into
/// `sysctl.d`, `modules-load.d` and `modprobe.d`, each file the realisation
/// of the instance's set by the build's realiser of its kind
/// ([`Realisers::realise_set`]; `kind` [`ResourceKind::Sysctl`] or
/// [`ResourceKind::KernelModule`]) -- the instance's file
/// `<directory>/<name>.conf` a directory ([`atomos_objects::KernelDirectory::file`]), said
/// `because` in its header, its lines in the order of their keys, root's
/// and `0644`, laid by the tree's one door there ([`Rootfs::lay_kernel`]),
/// which every other writer finds shut. An instance that sets nothing in a
/// directory writes no file there.
///
/// Until the engine's executor realises what modules declare (roadmap
/// M15.79), a module's step asks here, with the resources it would
/// declare, through a view of nothing ([`Nothing`]): the kernel's
/// realisers read nothing.
///
/// # Errors
///
/// [`Error::Unsupported`] for a name or a reason the vocabulary refuses,
/// and for what the realisers refuse -- a resource of another kind, one its
/// files cannot say, two values of one key -- naming `module`, and
/// [`Error::Tree`] naming the paths.
pub fn install_kernel(
    rootfs: &mut Rootfs,
    module: ModuleId,
    (kind, name): (ResourceKind, &str),
    because: &str,
    resources: &[Resource],
) -> Result<(), Error> {
    let instance = Instance {
        name: Name::read(name).map_err(Error::vocabulary(module, "the file's name"))?,
        reason: Line::read(because).map_err(Error::vocabulary(module, "the file's reason"))?,
    };
    let realised = Realisers::built()
        .realise_set(&instance, kind, resources, &mut Nothing)
        .map_err(|refusal| Error::Unsupported {
            module,
            problem: atomos_error::said(&refusal),
        })?;
    rootfs
        .lay_kernel(&realised.patch, kernel_grant())
        .map_err(|source| {
            Error::tree(
                module,
                format!(
                    "writing {}",
                    realised
                        .patch
                        .entries()
                        .keys()
                        .map(NormalPath::text)
                        .collect::<Vec<_>>()
                        .join(" and ")
                ),
                source,
            )
        })
}

/// The grant to lay what the kernel's realisers make, held by
/// [`install_kernel`] alone.
#[expect(
    clippy::disallowed_methods,
    reason = "the system file module's one way into the directories the kernel is set by lays \
              what the kernel's realisers make, and nothing else does (ci/owners.tsv)"
)]
const fn kernel_grant() -> KernelGrant {
    KernelGrant::issue()
}

/// The kernel parameter `key` set to `value`, as `module` writes them, in
/// either of `sysctl.d(5)`'s spellings -- a name that may hold a dot, an
/// interface's, in the path's (`net/ipv4/conf/{name}/proxy_arp`).
///
/// # Errors
///
/// [`Error::Unsupported`] naming `module` for a key or a value the
/// vocabulary refuses.
pub fn parameter(module: ModuleId, key: &str, value: &str) -> Result<Resource, Error> {
    Ok(Resource::Sysctl(Sysctl {
        // A key names a setting and holds no secret: said in the module's
        // sentence, as the vocabulary's refusal says no text.
        key: SysctlKey::read(key).map_err(|refusal| {
            Error::vocabulary(module, format!("a kernel parameter's key {key:?}"))(refusal)
        })?,
        value: Line::read(value)
            .map_err(Error::vocabulary(module, "a kernel parameter's value"))?,
    }))
}

/// The kernel module `name` loaded at boot, as `module` names it.
///
/// # Errors
///
/// [`Error::Unsupported`] naming `module` for a name the vocabulary
/// refuses.
pub fn loaded(module: ModuleId, name: &str) -> Result<Resource, Error> {
    kernel_module(module, name, Setting::Load)
}

/// The kernel module `name` given `options` whenever it loads, as `module`
/// writes them.
///
/// # Errors
///
/// [`Error::Unsupported`] naming `module` for a name or options the
/// vocabulary refuses.
pub fn options(module: ModuleId, name: &str, options: &str) -> Result<Resource, Error> {
    kernel_module(
        module,
        name,
        Setting::Options(
            Line::read(options).map_err(Error::vocabulary(module, "a kernel module's options"))?,
        ),
    )
}

/// The kernel module `name` with `setting`, as `module` names it.
fn kernel_module(module: ModuleId, name: &str, setting: Setting) -> Result<Resource, Error> {
    Ok(Resource::KernelModule(KernelModule {
        name: ModuleName::read(name).map_err(|refusal| {
            Error::vocabulary(module, format!("a kernel module's name {name:?}"))(refusal)
        })?,
        setting,
    }))
}

/// Write a unit, or a unit's drop-in: [`install`] for the one module that
/// renders them.
///
/// The third argument is what makes it that one module's. A
/// [`Builder`](crate::systemd::Builder) has a field private to the unit
/// module, so nothing else can make one, and it holds the tree's grant to
/// place a unit, noted in the tree's record of units
/// ([`Rootfs::placed_units`]): a unit in an image is the unit builder's
/// typed record rendered or it is not written at all.
///
/// # Errors
///
/// [`Error::Tree`] naming the path.
pub(crate) fn install_unit(
    rootfs: &mut Rootfs,
    file: &SystemFile,
    builder: crate::systemd::Builder,
) -> Result<(), Error> {
    rootfs
        .place_unit(
            &file.path,
            Entry::file(ended(headed(file)), u32::from(MODE)),
            builder.grant(),
        )
        .map_err(|source| Error::tree(ID, format!("writing {}", file.path), source))
}

/// The two lines every file of these starts with that can carry a comment
/// ([`atomos_composition::header`]).
/// What [`install`] writes for `file`: its header, then its contents -- the
/// text a later reader compares to tell atomos's own file from another's.
pub(crate) fn headed(file: &SystemFile) -> String {
    let mut contents = atomos_composition::header(&file.because);
    contents.push_str(&file.contents);
    contents
}

/// Refuse `path` in a directory `systemd-tmpfiles` reads, for the system or
/// for a person, `because` the caller's reason: it applies every line there
/// at every start, and a line is written by the one writer, for a place in
/// memory.
fn not_tmpfiles(path: &str, because: &str) -> Result<(), Error> {
    if within(TMPFILES_DIRECTORIES, path) || within(USER_TMPFILES_DIRECTORIES, path) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{path} is in a directory systemd-tmpfiles reads, which applies every line there \
                 at every start, and its lines are written by the one writer of them alone \
                 (atomos_modules::tmpfiles), for a place in memory: {because}"
            ),
        });
    }
    Ok(())
}

/// Whether `path` is in, or is, one of `directories`.
fn within(directories: &[&str], path: &str) -> bool {
    let path = path.trim_start_matches('/');
    directories.iter().any(|directory| {
        path.strip_prefix(directory.trim_start_matches('/'))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// Write a file whose whole content **is** one value, or is in a format that
/// has no comments.
///
/// `/etc/hostname` is the machine's name and nothing else. The header this
/// module puts on a configuration file would be two lines of comment inside a
/// value — and while systemd happens to skip them, `hostname`, a shell script
/// and anything else that simply reads the file do not. JSON, which Chromium's
/// policy is written in, has no comments at all. Such a file gets no header,
/// and everything else about it is the same.
///
/// The reason is still an argument, because it still reaches the build log and
/// the message when the write is refused.
///
/// # Errors
///
/// [`Error::Tree`] naming the path, for one in systemd's directories or the
/// kernel's as [`install`] refuses it.
pub fn install_value(rootfs: &mut Rootfs, file: &SystemFile) -> Result<(), Error> {
    not_tmpfiles(&file.path, &file.because)?;
    put(rootfs, file, file.contents.clone())
}

/// The half the writers share: one mode, one owner, one newline at the end.
fn put(rootfs: &mut Rootfs, file: &SystemFile, contents: String) -> Result<(), Error> {
    rootfs
        .write(&file.path, &ended(contents), u32::from(MODE))
        .map_err(|source| Error::tree(ID, format!("writing {}", file.path), source))
}

/// `contents` ending in one newline, as bytes.
fn ended(mut contents: String) -> Vec<u8> {
    if !contents.ends_with('\n') {
        contents.push('\n');
    }
    contents.into_bytes()
}

/// A system fact expressed as a symbolic link.
///
/// Some configuration is not a file with contents — the timezone is a link to
/// a compiled zone, and the place a second tool looks for a setting is a link
/// to the place the first one keeps it. They go through this module for the
/// same reason files do: one place decides what a system path may be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemLink {
    /// Where the link goes, absolute inside the image.
    pub path: String,
    /// What it points at, stored exactly as written.
    pub target: String,
    /// Why, in one line, for the build log.
    ///
    /// It cannot be written into the link — a link has no contents — so unlike
    /// a file's header this reaches the build log and nothing else. That is
    /// the whole difference between the two.
    pub because: String,
}

/// Make a link that expresses a system setting.
///
/// # Errors
///
/// [`Error::Tree`] naming the path, for a link in systemd's directories or
/// the kernel's as [`install`] refuses a file there.
pub fn link(rootfs: &mut Rootfs, link: &SystemLink) -> Result<(), Error> {
    not_tmpfiles(&link.path, &link.because)?;
    rootfs
        .link(&link.path, &link.target)
        .map_err(|source| Error::tree(ID, format!("linking {}", link.path), source))
}

/// Make a link in a directory `systemd-tmpfiles` reads: [`link`] for the
/// one writer of their files, whose [`crate::tmpfiles::Writer`] only it
/// makes -- a vendor's file masked by one of its name that leads to
/// `/dev/null` (`tmpfiles.d(5)`).
///
/// # Errors
///
/// [`Error::Tree`] naming the path.
pub(crate) fn link_tmpfiles(
    rootfs: &mut Rootfs,
    link: &SystemLink,
    _: crate::tmpfiles::Writer,
) -> Result<(), Error> {
    rootfs
        .link(&link.path, &link.target)
        .map_err(|source| Error::tree(ID, format!("linking {}", link.path), source))
}

/// Put a link in the place of what the image has there: what [`link`] does,
/// for a path whose file is no package's and is replaced on purpose.
///
/// # Errors
///
/// [`Error::Tree`] naming the path, if the tree refuses taking away what
/// is there or putting the link in its place -- for a link in or above
/// systemd's directories or the kernel's, before anything is taken away
/// ([`Rootfs::admits`]).
pub fn replace(rootfs: &mut Rootfs, link: &SystemLink) -> Result<(), Error> {
    not_tmpfiles(&link.path, &link.because)?;
    rootfs
        .admits(
            &link.path,
            &atomos_modulekit::rootfs::Content::Symlink(link.target.clone()),
        )
        .and_then(|()| rootfs.remove(&link.path))
        .and_then(|_| rootfs.link(&link.path, &link.target))
        .map_err(|source| Error::tree(ID, format!("linking {}", link.path), source))
}

/// The interface `name` names, read as the program a file of settings is
/// for reads it, by the one reader of a network card's name (M3.388):
/// `what` it is, said where it names none.
///
/// # Errors
///
/// [`Error::Unsupported`] of `module` where `name` is no interface's: a
/// mistake of the project's assembly, whose networks', links' and tunnels'
/// names are their interfaces'.
pub(crate) fn interface(
    module: ModuleId,
    name: &str,
    what: &str,
) -> Result<atomos_interface_name::InterfaceName, Error> {
    atomos_interface_name::InterfaceName::read(name.as_bytes()).map_err(|refused| {
        Error::Unsupported {
            module,
            problem: format!(
                "{name:?}, {what}, is no interface's name: {}",
                atomos_error::said(&refused)
            ),
        }
    })
}

/// What `module` says of a file of settings it cannot write, as a
/// conversion of the writer's error, the value no line of it holds
/// (decision 0367): a configuration its check let through that the file
/// cannot carry.
pub(crate) fn unwritable<E: std::error::Error>(module: ModuleId) -> impl FnOnce(E) -> Error {
    move |error| Error::Unsupported {
        module,
        problem: format!(
            "a file of settings cannot be written: {}",
            atomos_error::said(&error)
        ),
    }
}

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("system-file");

/// The module itself, for the registry.
///
/// It contributes no steps of its own: nothing in the configuration says
/// "write this system file" directly, and the schema has no field for it
/// (§11b). What it is in the registry for is the interface above — and being
/// registered is what makes the ordering declarations of the modules that call
/// it mean something.
#[derive(Debug)]
pub struct SystemFileModule;

impl Module for SystemFileModule {
    fn id(&self) -> ModuleId {
        ID
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::module::ModuleId;

    /// Verifies: REQ-SETTINGLINES-6. Technique: partition. Oracle:
    /// specification -- a value no line holds is said by the module that
    /// could not write it, with the writer's refusal.
    #[test]
    fn a_file_of_settings_that_cannot_be_written_is_said_by_its_module() {
        let refused = atomos_update::settings::Settings {
            project: "office\n".to_owned(),
            machine: "gw".to_owned(),
            cluster: None,
            restart: None,
        }
        .written()
        .expect_err("refused");
        assert_eq!(
            super::unwritable(ModuleId::new("updates"))(refused).to_string(),
            "updates: a file of settings cannot be written: the setting project and its value \
             are no setting a line holds: a name of lower-case letters, digits and `_`, and a \
             value that is not empty, holds no control character and begins and ends with no \
             space"
        );
    }
}
