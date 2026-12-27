// SPDX-License-Identifier: Apache-2.0

//! `kernel` — what the machine boots, in the image it boots.
//!
//! Every atomos machine boots a Unified Kernel Image, so every image needs a
//! kernel and the stub that starts it. Neither is a field: there is nothing to
//! choose between here, and a configuration that could ask for no kernel would
//! be a configuration that describes a system nobody can start.
//!
//! ## Why they are installed rather than taken from the build machine
//!
//! The kernel, its modules and the EFI stub all come **from the image being
//! built**, through [`crate::apt`], and not from the machine running the
//! build. The alternative — reading `/boot/vmlinuz` and
//! `/usr/lib/systemd/boot/efi` off the builder — would make the image depend
//! on which distribution the operator happens to run, which is the thing this
//! project is for. It also means the kernel version, the modules beside it and
//! the stub are one set that was installed together.
//!
//! ## No initramfs from the distribution
//!
//! Installing a kernel on Debian pulls `initramfs-tools`, whose hook builds an
//! initramfs for that kernel. This system's initramfs is
//! [built by atomos](../../../../docs/output/initramfs.md) and lives inside the
//! UKI, so the distribution's would be thirty-six megabytes nothing ever
//! reads.
//!
//! Two things stop it, and they are two because the first is somebody else's
//! script: `INITRD=No` in the environment every package is installed under
//! ([`crate::apt`]), which is what that hook reads and exits on — and, after
//! the install, the file itself if one appeared anyway. The second costs
//! nothing when the first worked and is the difference between a hook that
//! changed under us and thirty-six silent megabytes.
//!
//! Not the two other ways there are. Recording `initramfs-tools` as installed
//! without installing it, as the first atomos did, makes dpkg's database say
//! something that is not so (§12a). And a drop-in has nowhere to go:
//! `update-initramfs.conf` reads no directory of drop-ins, and its
//! `update_initramfs=no` stops an update (`-u`), not the creation (`-c`) the
//! kernel's own hook asks for. `INITRD=No` is the switch that hook reads.
//!
//! ## No module that is blocked, and none that needs one
//!
//! The modules no atomos machine loads ([`blocklist`]) are not in the
//! image at all (the owner, 2026-12-20): dpkg leaves them out of the
//! kernel's package as it unpacks it, by [`crate::apt`]'s filters, and the
//! package's own `postinst` lists what it did unpack with `depmod`, so
//! `modules.dep`, `modules.alias` and the rest name nothing that is not
//! there. Nothing is deleted from what a package laid (§12a).
//!
//! What that could break, the step proves it did not, after every install:
//! no blocked module is in the tree -- a filter that no longer matches the
//! kernel's file names would ship them silently -- and every module that is
//! needs nothing that is not, by the modules each one names in its own
//! `.modinfo` ([`atomos_kernel_modules::modinfo`]), which the kernel's
//! build worked out from the symbols it uses. A module that stayed and
//! needs one that went refuses the image, naming both: the blocklist names
//! every module that depends on one it names, and a kernel that grew a new
//! one is found here, not on a machine that cannot load it.
//!
//! And none is built in: the kernel never loads a module that is part of
//! it, so neither its own refusal by name (`module_blacklist=`, the
//! blocklist's page) nor a missing file keeps one out. The step refuses a
//! kernel whose `modules.builtin` names a blocked module, as it refuses one
//! that ships its file.
//!
//! ## The congestion control a way out's routes name
//!
//! A network plan names a TCP congestion control on each way out's
//! default routes (`atomos_network_plan::WAY_OUT_CONGESTION`, BBR) as a
//! fact of the image, and the kernel loads its module as the route is
//! written: never a list the Network Manager reads of the running kernel,
//! which names only what is loaded. The step proves the fact: a kernel
//! whose tree has modules and carries none of every congestion control a
//! plan may name, as a module or built in, refuses the image, whatever the
//! image's plan names: carrying them is a rule of atomos's kernels (roadmap
//! M5.26), and the refusal names the module and the control that asks for
//! it. On a machine whose kernel lacks it anyway, the manager writes the
//! way out's default without it and says so.

use std::collections::BTreeSet;

use atomos_archive_decoder::{Bounds, Encoding, PRESET_MEMORY, decode};
use atomos_archive_methods::Xz;
use atomos_config::expectations::blocklist;
use atomos_config::schema::Config;
use atomos_error::said;
use atomos_kernel_modules::{Name, builtin, modinfo};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modulekit::step::Step;
use atomos_network_plan::CongestionControl;

use crate::apt::{self, MODULE_TREE, Request};

mod firmware;

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("kernel");

/// The kernel and the program the firmware starts.
///
/// `linux-image-amd64` is the metapackage that tracks the current ABI, which
/// is what an image built today should have. `systemd-boot-efi` carries the
/// stub the UKI is assembled around; nothing about it is a boot loader, and
/// nothing installs one.
const PACKAGES: &[&str] = &["linux-image-amd64", "systemd-boot-efi"];

/// What the distribution's initramfs is called, as the key of an entry in the
/// image.
const DISTRIBUTION_INITRAMFS: &str = "boot/initrd.img-";

/// The module.
#[derive(Debug)]
pub struct Kernel;

impl Module for Kernel {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[apt::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }

    /// Its step asks the build facility for the firmware releases' manifest
    /// where it lays firmware (its `firmware` module's work, on a real
    /// machine): a build whose plan holds it is given the facility -- one of
    /// the kernel's step alone too, an image beside another system's -- and
    /// a build of recipes alone (`--recipes-only`) runs it, so that the
    /// warming of the recipes makes the manifest every machine asks for. A
    /// virtual machine's step lays none and asks nothing of the facility.
    fn builds_from_source(&self, step: &Step) -> bool {
        firmware::lays(step)
    }
}

impl Legacy for Kernel {
    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // One step, always, whatever the configuration says -- like the
        // firewall, and for the same kind of reason: a machine that cannot
        // start is not a machine this project builds. On a machine that
        // takes firmware the same step lays its devices' firmware and the
        // processors' microcode from their projects' own releases after the
        // kernel ([`firmware`]): what it lays is read from the kernel's own
        // modules as the install left them, before anything else adds one.
        let step = apt::installing(
            Step::new(ID, "Install Linux kernel", crate::limits::INSTALLS),
            PACKAGES.iter().copied(),
        );
        Ok(vec![firmware::with(step, config)?])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        apt::install(build, &Request::of(PACKAGES.iter().copied())?)?;

        // If one appeared anyway. The hook that makes it is a script in
        // somebody else's package, and thirty-six megabytes nothing reads is
        // not something to find out about later.
        let unwanted: Vec<String> = build
            .image
            .entries()
            .keys()
            .filter(|path| path.starts_with(DISTRIBUTION_INITRAMFS))
            .map(|path| format!("/{path}"))
            .collect();
        for path in unwanted {
            build.image.remove(&path).map_err(|source| {
                Error::tree(ID, "taking the distribution's initramfs back out", source)
            })?;
        }
        modules_whole(build.image)?;
        firmware::lay(step, build)
    }
}

/// The most a module may be once decompressed: twice the largest in
/// Debian's kernel today, `amdgpu`'s 36 MiB, rounded up. A larger one is
/// refused, never read cut short: an ELF object's section headers are at
/// its end.
const LARGEST_MODULE: u64 = 128 << 20;

/// A module file of the tree: its path, as the tree keys it, and its name,
/// as kmod compares one ([`Name`]).
struct ModuleFile<'a> {
    path: &'a str,
    name: Name,
}

/// That no blocked module is in the image, and that every module that is
/// finds every module it needs, in each release's tree.
///
/// Verifies: STD-SEC-37 (no module of a blocked category shipped; Q-064,
/// Q-074, the owner 2026-12-20), every name of [`blocklist::BLOCKED`] on
/// every image -- class S: the absence is the property, as a module that is
/// shipped is attack surface the decision removes, whether anything loads
/// it or not (the blocklist refuses it by name; a module of the tree is one
/// signature check away from the kernel). The running machine is asked per
/// category beside it (`hardening:not_shipped/<category>`).
fn modules_whole(image: &Rootfs) -> Result<(), Error> {
    let tree = MODULE_TREE.trim_start_matches('/');
    let releases: BTreeSet<&str> = image
        .entries()
        .keys()
        .filter_map(|path| {
            path.strip_prefix(tree)?
                .strip_prefix('/')?
                .split('/')
                .next()
        })
        .filter(|release| !release.is_empty())
        .collect();
    for release in releases {
        let under = format!("{tree}/{release}/");
        let files = module_files(image, release, &under)?;
        if files.is_empty() {
            // No module tree: what a stand-in kernel leaves, with nothing
            // to prove of it.
            continue;
        }
        if let Some(blocked) = files.iter().find(|file| blocklist::blocked(&file.name)) {
            return Err(unsupported(format!(
                "/{} is a module every image blocks, and dpkg's filter did not keep it out of \
                 the kernel's package: the kernel names its files in a way the filter does not \
                 match (atomos_config::expectations::blocklist)",
                blocked.path
            )));
        }
        let builtin = built_in(image, &under)?;
        if let Some(blocked) = builtin.names().find(|name| blocklist::blocked(name)) {
            return Err(unsupported(format!(
                "the kernel for {release} has {blocked} built in, a module every image blocks: \
                 the kernel never loads a module that is part of it, so nothing refuses it \
                 (/{under}{}; atomos_config::expectations::blocklist)",
                builtin::FILE
            )));
        }
        let present: BTreeSet<&Name> = files.iter().map(|file| &file.name).collect();
        let mut wanting = Vec::new();
        for (file, needed) in all_needs(image, &files)? {
            let needed = Name::new(&needed);
            if !present.contains(&needed) && !builtin.contains(&needed) {
                wanting.push(format!("{} needs {needed}", file.name));
            }
        }
        if !wanting.is_empty() {
            return Err(unsupported(format!(
                "the image's modules for {release} need modules it does not carry: {}. A module \
                 that needs a blocked one is blocked too -- named in \
                 atomos_config::expectations::blocklist beside it",
                wanting.join(", ")
            )));
        }
        congestion_carried(release, &present, &builtin)?;
    }
    Ok(())
}

/// That the kernel for `release` carries the module of every TCP
/// congestion control a network plan may name on a way out's default
/// routes ([`CongestionControl::ALL`]), among the modules `present` or
/// `builtin`: the plan names it as a fact of the image, and the kernel
/// loads it as the route is written -- a kernel without it would refuse
/// the route whole, and the way out would have no default.
///
/// Verifies: REQ-NET-811, every image whose kernel has a module tree.
fn congestion_carried(
    release: &str,
    present: &BTreeSet<&Name>,
    builtin: &builtin::Builtin,
) -> Result<(), Error> {
    for control in CongestionControl::ALL {
        let module = Name::new(control.module());
        if !present.contains(&module) && !builtin.contains(&module) {
            return Err(unsupported(format!(
                "the kernel for {release} carries no {module}, the module of the TCP congestion \
                 control {} a network plan names on a way out's default routes: every kernel of \
                 atomos carries it, as a module or built in (roadmap M5.26; \
                 atomos_network_plan::CongestionControl)",
                control.word()
            )));
        }
    }
    Ok(())
}

/// How a module's file ends: Kbuild's object, and the one compression
/// Debian's kernel uses.
const MODULE_SUFFIXES: &[&str] = &[".ko", ".ko.xz"];

/// What a module's file name holds before a compression's suffix.
const COMPRESSED: &str = ".ko.";

/// The module files of `release`'s tree, which lies under `under`, each
/// with its name. Refused: a file compressed in a way the step does not read
/// (`.ko.zst`, say) -- whose module would be neither proven nor refused, and
/// which dpkg's filter, matching `.ko*`, still keeps out if it is blocked --
/// and a tree that holds files but not one module the step reads, where
/// every proof below would hold of nothing. A release's directory with no
/// file at all is no module tree: what a stand-in kernel leaves.
fn module_files<'a>(
    image: &'a Rootfs,
    release: &str,
    under: &str,
) -> Result<Vec<ModuleFile<'a>>, Error> {
    let mut files = Vec::new();
    let mut others = 0_usize;
    let in_tree = image
        .entries()
        .range(under.to_owned()..)
        .take_while(|(path, _)| path.starts_with(under))
        .filter(|(_, entry)| !matches!(entry.content, Content::Directory));
    for (path, _) in in_tree {
        let file = path.rsplit('/').next().unwrap_or(path);
        if let Some(name) = MODULE_SUFFIXES
            .iter()
            .find_map(|suffix| file.strip_suffix(suffix))
        {
            files.push(ModuleFile {
                path,
                name: Name::new(name),
            });
        } else if file.contains(COMPRESSED) {
            return Err(unsupported(format!(
                "/{path} is a module compressed in a way the kernel step does not read (it reads \
                 {}): whether it is blocked, or needs one that is, could not be proven",
                MODULE_SUFFIXES.join(", ")
            )));
        } else {
            others += 1;
        }
    }
    if files.is_empty() && others > 0 {
        return Err(unsupported(format!(
            "the kernel's tree for {release} holds {others} files and not one module the kernel \
             step reads ({}): what it proves of the modules would hold of none",
            MODULE_SUFFIXES.join(", ")
        )));
    }
    Ok(files)
}

/// The modules built into the kernel of the tree under `under`, as
/// `modules.builtin` lists them, read by the one reader of the kernel's
/// module files. Refused: a tree of modules without the file, which every
/// kernel's build writes beside them -- where it is missing, no module
/// built in could be proven not blocked, and a need met by one could not be
/// told from one missed -- and one that is not of `depmod`'s form.
fn built_in(image: &Rootfs, under: &str) -> Result<builtin::Builtin, Error> {
    let path = format!("/{under}{}", builtin::FILE);
    let listed = image.read(&path).ok_or_else(|| {
        unsupported(format!(
            "the kernel's tree holds modules and no {path}, which its build writes beside them: \
             whether a module every image blocks is built in, where nothing refuses it, could \
             not be proven"
        ))
    })?;
    builtin::read(&String::from_utf8_lossy(listed))
        .map_err(|error| unsupported(format!("{path}: {}", said(&error))))
}

/// Every module each of `files` needs, beside it: read on every processor
/// there is, since a kernel has four thousand modules to decompress -- half
/// a gigabyte, three seconds on one processor. As many threads as the
/// machine has processors, whatever else it runs: the build's step is the
/// one that waits for them, and they end with it. Each thread fills a slot of
/// its own; one that panics is the scope's panic, said where it began.
fn all_needs<'a>(
    image: &Rootfs,
    files: &'a [ModuleFile<'a>],
) -> Result<Vec<(&'a ModuleFile<'a>, String)>, Error> {
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let chunks: Vec<&[ModuleFile<'a>]> =
        files.chunks(files.len().div_ceil(threads).max(1)).collect();
    let mut read: Vec<Result<Vec<(&ModuleFile<'a>, String)>, Error>> =
        chunks.iter().map(|_| Ok(Vec::new())).collect();
    std::thread::scope(|scope| {
        for (chunk, slot) in chunks.iter().zip(read.iter_mut()) {
            scope.spawn(move || {
                *slot = chunk
                    .iter()
                    .map(|file| {
                        Ok(needs(image, file.path)?
                            .into_iter()
                            .map(move |needed| (file, needed)))
                    })
                    .collect::<Result<Vec<_>, Error>>()
                    .map(|each| each.into_iter().flatten().collect());
            });
        }
    });
    read.into_iter().try_fold(Vec::new(), |mut all, one| {
        all.extend(one?);
        Ok(all)
    })
}

/// The object of the module `file` at `path`, decompressed where Debian
/// compressed it, by the one bounded decoder: refused past
/// [`LARGEST_MODULE`], never read cut short.
fn object(path: &str, file: &[u8]) -> Result<Vec<u8>, Error> {
    // An xz stream, as Kbuild compresses Debian's modules, told by its first
    // bytes.
    if Encoding::of(file) != Some(Encoding::Xz) {
        return Ok(file.to_vec());
    }
    let bounds = Bounds {
        expanded_bytes: LARGEST_MODULE,
        memory_bytes: PRESET_MEMORY,
    };
    decode(Xz::default(), file, bounds).map_err(|error| {
        unsupported(format!(
            "{path} could not be decompressed: {}",
            said(&error)
        ))
    })
}

/// The modules the module at `path` names as the ones it needs.
fn needs(image: &Rootfs, path: &str) -> Result<Vec<String>, Error> {
    let file = image
        .read(&format!("/{path}"))
        .ok_or_else(|| unsupported(format!("/{path} is a module that is no regular file")))?;
    let object = object(&format!("/{path}"), file)?;
    modinfo::read(&object)
        .map(|modinfo| modinfo.depends)
        .map_err(|error| unsupported(format!("/{path}: {}", said(&error))))
}

/// What this module cannot do, said as its own.
fn unsupported(problem: String) -> Error {
    Error::Unsupported {
        module: ID,
        problem,
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::Legacy as _;

    use super::Kernel;

    /// Requirement: a plan of the kernel's step alone builds from source,
    /// as the engine reads it of each step's module by the registry: the
    /// build is given the facility the firmware's recipe is asked of, and a
    /// build of recipes alone runs that step (QA's look 176535a262: an image
    /// beside another system had no build facility, and the warming never
    /// ran the kernel's step; the coordinator's ruling of 2026-12-27, point
    /// 1). Technique: scenario -- a real machine's plan cut to the kernel's
    /// step. Oracle: the module's own word, by the registry.
    #[test]
    fn a_plan_of_the_kernel_s_step_alone_builds_from_source() {
        let config = atomos_config::recommended::on(
            "sites:\n  - name: here\n    timezone: Europe/Vienna\n",
            "",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let steps = Kernel
            .steps(&config, &Generated::default())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(steps.len(), 1);
        let registry = crate::registry().expect("the standard library");
        let from_source = |steps: &[atomos_modulekit::step::Step]| {
            steps.iter().rposition(|step| {
                registry
                    .get(step.module)
                    .is_some_and(|module| module.builds_from_source(step))
            })
        };
        assert_eq!(from_source(&steps), Some(0));
        // A virtual machine's step lays no firmware, and asks nothing of the
        // facility: its plan is given none, and a build of its recipes
        // alone runs nothing.
        let virtual_machine =
            atomos_config::recommended::alone("vm.atomos.yaml", "vm", "target: vm\n")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let steps = Kernel
            .steps(&virtual_machine, &Generated::default())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(steps.len(), 1);
        assert_eq!(from_source(&steps), None);
    }
}
