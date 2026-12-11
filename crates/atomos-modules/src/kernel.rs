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
//! [built by atomos](../../../docs/output/initramfs.md) and lives inside the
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

use atomos_config::schema::{Config, Target};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};

/// The name the configuration and the build log use.
pub const ID: &str = "kernel";

/// The kernel, the program the firmware starts, and what every processor needs.
///
/// `linux-image-amd64` is the metapackage that tracks the current ABI, which
/// is what an image built today should have. `systemd-boot-efi` carries the
/// stub the UKI is assembled around; nothing about it is a boot loader, and
/// nothing installs one.
///
/// **The microcode for both vendors, on every image** (§12c, Q-068). It is basic
/// protection rather than a choice — nearly every update is a published
/// processor vulnerability — and the delivery step loads it early from the UKI,
/// which is the only way an update applies before the kernel has done anything
/// with the processor. The wrong vendor's is inert.
const PACKAGES: &[&str] = &[
    "linux-image-amd64",
    "systemd-boot-efi",
    "intel-microcode",
    "amd64-microcode",
];

/// The general firmware, on every machine that has real hardware (§12c).
///
/// In the spirit of rather more compatibility than less: a network card, a
/// storage controller or a graphics card that needs a blob to come up is not a
/// driver category anybody thinks to name. `firmware-linux-nonfree` is Debian's
/// own metapackage for it. A virtual machine does not get it — virtual hardware
/// needs no firmware blobs — which is why this is its own list: the `vm` target
/// leaves it out.
const FIRMWARE: &[&str] = &["firmware-linux-nonfree", "firmware-misc-nonfree"];

/// What the step says about hardware that is real, and about hardware that is
/// not.
const REAL: &str = "real";
const VIRTUAL: &str = "virtual";

/// What a kernel step installs on this kind of hardware.
fn packages(hardware: &str) -> Vec<&'static str> {
    let firmware: &[&str] = if hardware == VIRTUAL { &[] } else { FIRMWARE };
    PACKAGES.iter().chain(firmware).copied().collect()
}

/// What the distribution's initramfs is called, as the key of an entry in the
/// image.
const DISTRIBUTION_INITRAMFS: &str = "boot/initrd.img-";

/// The module.
#[derive(Debug)]
pub struct Kernel;

impl Module for Kernel {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[apt::ID]
    }

    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // One step, always, whatever the configuration says -- like the
        // firewall, and for the same kind of reason: a machine that cannot
        // start is not a machine this project builds. What it installs depends
        // on one thing, whether the hardware is real, and that is an input so a
        // virtual machine's kernel step is not served a real machine's.
        let hardware = if config.target_or_default() == Target::Vm {
            VIRTUAL
        } else {
            REAL
        };
        Ok(vec![
            apt::installing(
                Step::new(
                    ID,
                    "Install Linux kernel and microcode",
                    crate::limits::INSTALLS,
                ),
                packages(hardware).iter().copied(),
            )
            .with("hardware", hardware),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let hardware = step.inputs.get("hardware").map_or(REAL, String::as_str);
        apt::install(
            build,
            &Request {
                packages: packages(hardware)
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect(),
            },
        )?;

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
        Ok(())
    }
}
