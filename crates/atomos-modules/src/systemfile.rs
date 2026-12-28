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
//!   `modprobe.d`), the kernel settings' realiser's file ([`install_kernel`]),
//!   never text. Where it reads one file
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

use atomos_composition::realise::{Instance, Nothing, Realisers, SetRealiser as _};
use atomos_composition::resource::{Content, File, KernelModule, Mode, Owner, Setting, Sysctl};
use atomos_composition::{
    KernelDirectory, KernelFiles, Line, ModuleName, Name, NormalPath, Resource, SysctlKey,
};
use atomos_config::schema::UNIT_DIRECTORIES;
use atomos_modulekit::declare::{Base, Declarations, Framing};
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::rootfs::Rootfs;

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
/// # fn named(file: &atomos_modules::systemfile::FileRef) -> &atomos_composition::NormalPath {
/// file.path()
/// # }
/// ```
///
/// ... but no code outside its module makes one:
///
/// ```compile_fail
/// # fn forged(path: atomos_composition::NormalPath) -> atomos_modules::systemfile::FileRef {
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
/// # Errors
///
/// [`Error::Unsupported`] for a path in a directory the kernel is set by,
/// whose lines are their realiser's ([`install_kernel`]), and where the
/// vocabulary refuses this module's own owner, which it takes as it is
/// written.
pub fn system_file(
    out: &mut Declarations<'_>,
    path: NormalPath,
    content: Content,
) -> Result<FileRef, Error> {
    not_a_kernel_file(path.text(), "a system file declared")?;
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

/// What frames this module's declarations for its callers: no other code
/// names it ([`Framing`]).
static FRAMING: Framing = Framing::new(ID);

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
/// A file in a directory systemd reads units from is not one of these: it is
/// a unit or a unit's drop-in, which only the unit builder renders and writes
/// (`install_unit`). Nor is a file in a directory the kernel is set by at
/// boot: its lines are kernel parameters and modules' settings, which only
/// their realiser writes ([`install_kernel`]).
///
/// # Errors
///
/// [`Error::Unsupported`] for a path in a unit directory or a directory the
/// kernel is set by, and [`Error::Tree`] naming the path.
pub fn install(rootfs: &mut Rootfs, file: &SystemFile) -> Result<(), Error> {
    not_a_unit(&file.path, &file.because)?;
    not_a_kernel_file(&file.path, &file.because)?;
    put(rootfs, file, headed(file))
}

/// Write the kernel parameters, or the loaded modules and modules'
/// options, `module`'s instance `name` declares: the one way into
/// `sysctl.d`, `modules-load.d` and `modprobe.d`, each file the realisation
/// of the instance's set by the build's realiser of its kind
/// ([`Realisers::realise_set`], [`KernelFiles`]) -- the instance's file
/// `<directory>/<name>.conf` a directory ([`KernelDirectory::file`]), said
/// `because` in its header, its lines in the order of their keys, root's
/// and `0644`. An instance that sets nothing in a directory writes no file
/// there.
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
    (files, name): (KernelFiles, &str),
    because: &str,
    resources: &[Resource],
) -> Result<(), Error> {
    let instance = Instance {
        name: Name::read(name).map_err(Error::vocabulary(module, "the file's name"))?,
        reason: Line::read(because).map_err(Error::vocabulary(module, "the file's reason"))?,
    };
    let realised = Realisers::built()
        .realise_set(&instance, files.kind(), resources, &mut Nothing)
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
        key: SysctlKey::read(key).map_err(Error::vocabulary(module, "a kernel parameter's key"))?,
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
        name: ModuleName::read(name)
            .map_err(Error::vocabulary(module, "a kernel module's name"))?,
        setting,
    }))
}

/// Write a unit, or a unit's drop-in: [`install`] for the one module that
/// renders them.
///
/// The third argument is what makes it that one module's. A
/// [`Builder`](crate::systemd::Builder) has a field private to the unit
/// module, so nothing else can make one, and a unit in an image is the unit
/// builder's typed record rendered or it is not written at all: there is no
/// constructor of raw unit text anywhere else.
///
/// # Errors
///
/// [`Error::Tree`] naming the path.
pub(crate) fn install_unit(
    rootfs: &mut Rootfs,
    file: &SystemFile,
    _: crate::systemd::Builder,
) -> Result<(), Error> {
    put(rootfs, file, headed(file))
}

/// The two lines every file of these starts with that can carry a comment
/// ([`atomos_composition::header`]).
fn headed(file: &SystemFile) -> String {
    let mut contents = atomos_composition::header(&file.because);
    contents.push_str(&file.contents);
    contents
}

/// Refuse `path` in a directory systemd reads units from, `because` the
/// caller's reason: a file there is a unit or a drop-in, and a link there
/// enables or masks one -- systemd loads what it points at as a unit.
fn not_a_unit(path: &str, because: &str) -> Result<(), Error> {
    if in_a_unit_directory(path) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{path} is in a directory systemd reads units from, and a unit is written by the \
                 unit builder alone ({}): {because}",
                crate::systemd::ID,
            ),
        });
    }
    Ok(())
}

/// Whether `path` is in, or is, a directory systemd reads units from.
pub(crate) fn in_a_unit_directory(path: &str) -> bool {
    let path = path.trim_start_matches('/');
    UNIT_DIRECTORIES.iter().any(|directory| {
        path.strip_prefix(directory.trim_start_matches('/'))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// Refuse `path` in a directory the kernel is set by at boot
/// ([`KernelDirectory::searched`]), or the file a package links into one
/// ([`KernelDirectory::linked_in`]), `because` the caller's reason: what
/// is there is a module instance's kernel parameters, loaded modules or
/// modules' options, which only their realiser writes
/// ([`install_kernel`]), each line a typed resource -- never text, which
/// could set what nothing declared, nor a link, which could mask a file a
/// package ships.
fn not_a_kernel_file(path: &str, because: &str) -> Result<(), Error> {
    let trimmed = path.trim_start_matches('/');
    let Some((directory, searched)) = KernelDirectory::EVERY.into_iter().find_map(|directory| {
        directory
            .searched()
            .iter()
            .chain(directory.linked_in())
            .find(|searched| {
                trimmed
                    .strip_prefix(searched.trim_start_matches('/'))
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
            .map(|searched| (directory, searched))
    }) else {
        return Ok(());
    };
    Err(Error::Unsupported {
        module: ID,
        problem: format!(
            "{path} is in {searched}, which is read as {}, whose files are written by the \
             realiser of their kind alone (systemfile::install_kernel), each line a declared \
             resource: {because}",
            directory.path()
        ),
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
/// [`Error::Unsupported`] for a path in a unit directory or a directory the
/// kernel is set by, as [`install`] refuses it, and [`Error::Tree`] naming
/// the path.
pub fn install_value(rootfs: &mut Rootfs, file: &SystemFile) -> Result<(), Error> {
    not_a_unit(&file.path, &file.because)?;
    not_a_kernel_file(&file.path, &file.because)?;
    put(rootfs, file, file.contents.clone())
}

/// The half the two share: one mode, one owner, one newline at the end.
fn put(rootfs: &mut Rootfs, file: &SystemFile, mut contents: String) -> Result<(), Error> {
    if !contents.ends_with('\n') {
        contents.push('\n');
    }
    rootfs
        .write(&file.path, contents.as_bytes(), u32::from(MODE))
        .map_err(|source| Error::tree(ID, format!("writing {}", file.path), source))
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
/// [`Error::Unsupported`] for a link in a unit directory or a directory
/// the kernel is set by, as [`install`] refuses a file there, and
/// [`Error::Tree`] naming the path.
pub fn link(rootfs: &mut Rootfs, link: &SystemLink) -> Result<(), Error> {
    not_a_unit(&link.path, &link.because)?;
    not_a_kernel_file(&link.path, &link.because)?;
    rootfs
        .link(&link.path, &link.target)
        .map_err(|source| Error::tree(ID, format!("linking {}", link.path), source))
}

/// Put a link in the place of what the image has there: what [`link`] does,
/// for a path whose file is no package's and is replaced on purpose.
///
/// # Errors
///
/// [`Error::Unsupported`] for a link in a unit directory or a directory
/// the kernel is set by, as [`link`] refuses it, and [`Error::Tree`]
/// naming the path, if the tree refuses
/// taking away what is there or putting the link in its place.
pub fn replace(rootfs: &mut Rootfs, link: &SystemLink) -> Result<(), Error> {
    not_a_unit(&link.path, &link.because)?;
    not_a_kernel_file(&link.path, &link.because)?;
    rootfs
        .remove(&link.path)
        .and_then(|_| rootfs.link(&link.path, &link.target))
        .map_err(|source| Error::tree(ID, format!("linking {}", link.path), source))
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
