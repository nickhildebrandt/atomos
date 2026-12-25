// SPDX-License-Identifier: Apache-2.0

//! `hardening` — the promises every image keeps, whether or not anybody asked.
//!
//! There is no block in the configuration for this and there will not be one:
//! [§12] says hardening is the default and not switchable, so what this module
//! does is decided here and the configuration decides exactly one thing about
//! it — whether the machine forwards packets, which follows from whether it
//! runs a network of its own rather than from a field.
//!
//! Every setting here is already claimed by the derived expectations, which is
//! the order this project works in: the claim exists, and this is what makes
//! it true. A promise nothing produces is a sentence in a document. The
//! kernel's settings are one table, `atomos_config::expectations`'s
//! [`kernel_settings`], which this module writes and the claims read: a
//! setting is never written that nothing claims, nor claimed that nothing
//! writes.
//!
//! [`kernel_settings`]: atomos_config::expectations::kernel_settings
//!
//! ## Module loading stays open, and only what is signed and wanted loads
//!
//! Images used to lock module loading once the machine was up. That guarantee
//! was **given up deliberately** ([§12], Q-064): a locked kernel is a kernel in
//! which a USB network adapter, a sound card or a dock plugged in after boot
//! does nothing at all, with nothing in the journal saying a policy is why.
//!
//! Two things replace it, neither a service of ours nor a file of this
//! module's, both words of the kernel's command line (the delivery step
//! writes it from `atomos_config::expectations::KERNEL_COMMAND_LINE`, because
//! the command line is part of the signed UKI):
//!
//! - **Only signed modules load**: `lockdown=integrity` and
//!   `module.sig_enforce=1`. Debian signs every module it builds, so its own
//!   kernel loads everything it ships and nothing else.
//! - **Of those, none the blocklist names**: `module_blacklist=`, from
//!   `atomos_config::expectations::blocklist`, which the image's module tree
//!   is cut by as well -- what is blocked is not shipped either (the owner,
//!   2026-12-20) -- and which the kernel holds as defence in depth: a module a
//!   later package brings, or one put there by hand, is refused by its name
//!   however it is loaded, `insmod` from any path among them. Every module
//!   that needs a blocked one is named in its own right, so each one is
//!   refused by its own name; the names are the Debian kernel's own, and an
//!   oracle holds them to a real one's `modules.dep`.
//!
//! ## No person holds a graphics card
//!
//! A graphics card's primary node, `/dev/dri/card*`, is granted to nobody
//! but its owner and group (decision 0293, rule 1): Debian tags it for the
//! person in front of the seat, and whoever opens a card while no session
//! holds DRM's master becomes its master, which is handed every
//! framebuffer of the card -- every other session's picture among them. A
//! udev rule takes the tag back ([`graphics_device_rules`]); a session's
//! compositor is handed its card by logind, which opens it as root, and
//! the render nodes, on which every app draws, keep the person's grant.
//!
//! ## UDF, loaded and mounted read-only
//!
//! UDF is not blocked (Q-636): DVDs, Blu-ray discs and Windows' installation
//! media are UDF, and the kernel loads its driver only when somebody mounts
//! such a medium. A person mounts one through udisks, and udisks mounts UDF
//! read-only and refuses a caller that asks for `rw`, whatever type the
//! caller names ([`udisks_mount_options`]; decision 0203, measurement 0153), which
//! removes UDF's write path from what a crafted medium reaches. What reading
//! it parses stays reachable when the person opens the medium, never by an
//! automount -- the caveat given to the owner with the decision.
//!
//! [§12]: ../../../CONTRIBUTING.md

use atomos_config::expectations::{
    GRAPHICS_DEVICE_RULES, KERNEL_SETTINGS_FILE, UDISKS_MOUNT_OPTIONS, graphics_device_rules,
    kernel_settings_file, udisks_mount_options,
};
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd::GENERATORS;
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("hardening");

/// The input of the step that says whether the machine forwards:
/// `true` or `false`, what
/// [`atomos_config::expectations::forwarding`] is told.
const FORWARDS: &str = "forwards";

/// The package of `sysctl(8)`, which the claims read each setting back
/// with (`sysctl -n`) and the breaking tests change one with, on every
/// machine: installed by the module that makes the settings true, not left
/// to whichever package happens to depend on it -- chrony did, through
/// `ucf`, until the time service took its place (decision 0207).
const PROCPS: &str = "procps";

/// What a masked generator's link points at, in [`GENERATORS`]: a link there
/// to `/dev/null` by a generator's name keeps that one from running, as
/// `systemd.generator(7)` says a generator is disabled.
const MASKED: &str = "/dev/null";

/// systemd's generators no atomos machine runs, each with why.
///
/// `systemd-ssh-generator` binds `sshd` -- wherever a configuration's `ssh`
/// block, or a package, installed it -- to sockets of its own: `AF_VSOCK`
/// port 22 in a virtual machine, `/run/ssh-unix-local/socket` always, and
/// whatever `systemd.ssh_listen=` or the `ssh.listen` credential names. Each
/// is a way in by SSH that the `ssh` block did not declare, past the
/// firewall's rules for `reachable_from`; and in a virtual machine without
/// vsock it fails at every boot (`Failed to query local AF_VSOCK CID`). atomos
/// uses none of them: SSH is the `ssh` block's, on the networks it names.
pub const MASKED_GENERATORS: &[(&str, &str)] = &[(
    "systemd-ssh-generator",
    "binds sshd to vsock and local sockets the ssh block does not declare",
)];

/// The module.
#[derive(Debug)]
pub struct Hardening;

impl Module for Hardening {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, apt::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // The one thing the configuration decides, and it decides it without a
        // field ([`forwarding`]).
        let routes = config.provides_a_network();

        let step = apt::installing(
            Step::new(
                ID,
                if routes {
                    "Harden kernel settings, and enable IP forwarding"
                } else {
                    "Harden kernel settings"
                },
                crate::limits::INSTALLS,
            ),
            [PROCPS],
        )
        .writes(Place::path(KERNEL_SETTINGS_FILE))
        .writes(Place::path(UDISKS_MOUNT_OPTIONS))
        .writes(Place::path(GRAPHICS_DEVICE_RULES));
        Ok(vec![
            masked()
                .fold(step, |step, (link, _)| step.writes(Place::path(link)))
                .with(FORWARDS, routes.to_string()),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let image = &mut *build.image;

        let forwards = match step.inputs.get(FORWARDS).map(String::as_str) {
            Some("true") => true,
            Some("false") => false,
            said => {
                return Err(Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "a step whose forwarding answer is {}, neither true nor false, which the \
                         planner does not produce",
                        said.map_or_else(|| "not there".to_owned(), |said| format!("{said:?}"))
                    ),
                });
            }
        };

        // The settings the claims hold the machine to, from the one table
        // both read.
        systemfile::install(
            image,
            &SystemFile {
                path: KERNEL_SETTINGS_FILE.to_owned(),
                contents: kernel_settings_file(forwards),
                because: "§12, which is not a block in the configuration".to_owned(),
            },
        )?;

        // The text the claim holds the machine to, its header in it.
        systemfile::install_value(
            image,
            &SystemFile {
                path: UDISKS_MOUNT_OPTIONS.to_owned(),
                contents: udisks_mount_options(),
                because: "§12 and Q-636: UDF is mounted read-only alone".to_owned(),
            },
        )?;

        // The text the claim holds the machine to, its header in it.
        systemfile::install_value(
            image,
            &SystemFile {
                path: GRAPHICS_DEVICE_RULES.to_owned(),
                contents: graphics_device_rules(),
                because: "decision 0293: no person is granted a graphics card's primary node"
                    .to_owned(),
            },
        )?;

        for (link, why) in masked() {
            image.link(&link, MASKED).map_err(|source| {
                Error::tree(ID, format!("masking {link}, which {why}"), source)
            })?;
        }
        apt::install(build, &Request::of([PROCPS])?)
    }
}

/// Each masked generator's link, with why it is masked.
fn masked() -> impl Iterator<Item = (String, &'static str)> {
    MASKED_GENERATORS
        .iter()
        .map(|(generator, why)| (format!("{GENERATORS}/{generator}"), *why))
}
