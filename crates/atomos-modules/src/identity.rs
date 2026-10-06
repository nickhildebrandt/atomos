// SPDX-License-Identifier: Apache-2.0

//! `identity` — what an image says it is, to anybody who has only the image.
//!
//! A machine that somebody inherits, or finds in a rack, has no configuration
//! file beside it. What it has is `/usr/lib/os-release`, which every tool on a
//! Linux system reads and which a boot menu shows. So the build's `name` and
//! `description` go there, and the two derived claims about them
//! (`identity:image_id`, `identity:pretty_name`) become true rather than
//! aspirational.
//!
//! ## The one file this project writes on top of a package's
//!
//! [`crate::systemfile`]'s rule is that a configuration file is not dropped on
//! top of a path a package owns, because the next upgrade fights over it. This
//! is the exception, and it is narrow enough to state in one paragraph:
//!
//! - There is **no fragment directory**. `os-release` is one file by
//!   specification; there is nowhere else to put a line.
//! - It is **no longer the distribution's statement**. The file answers "what
//!   is this system", and this system is an atomos image that happens to have
//!   been assembled out of Debian packages.
//! - Nothing upgrades in place. The image is replaced whole, so the fight the
//!   rule prevents cannot happen here.
//!
//! What is kept is everything the distribution said about *itself* — `ID`,
//! `VERSION_ID`, the URLs — because that is still true and a tool that looks
//! up "which distribution's packages am I holding" should still find the
//! answer. `IMAGE_ID` and `IMAGE_VERSION` exist in the specification for
//! exactly this layering, and `PRETTY_NAME` is what a person sees.
//!
//! ## And how it reaches its machine
//!
//! `/etc/atomos/target` says `installation`, `network_boot` or `vm`, which is the one
//! thing about an image that changes what the **first boot** may assume: an
//! installation has somewhere to record that first-boot work already happened,
//! and a network-booted machine has nowhere, so it happens again every time.
//!
//! It is written here for the same reason `os-release` is: it is what the image
//! says about itself, to whatever reads it later — and the thing that will read
//! it is the first boot, which does not exist yet. A claim about it does
//! ([the schema](../../../docs/schema/README.md)), which is why the file is
//! written now rather than when its reader arrives.
//!
//! ## The identity this image must *not* have
//!
//! The base image ships a machine ID, and it is the same one in every copy of
//! it — so every machine built from one configuration would answer to the same
//! name on a DHCP lease, in a journal and to anything else that asks systemd
//! who this machine is. A machine ID belongs to the machine (master prompt
//! section 25), so the image carries an **empty** `/etc/machine-id`, which is
//! systemd's own way of saying "make one on the first boot".
//!
//! It is also what makes that first boot *be* one: `ConditionFirstBoot=yes` is
//! how a unit says "only on a machine that has never run", and the answer
//! comes from this file. The unit that makes this machine's SSH host keys was
//! one of those, so an image that inherited a machine ID was an image whose
//! `sshd` could not start — which is how this was found. That unit now asks
//! whether the keys are there instead ([`crate::ssh`]); the units Debian's
//! packages ship still ask about the first boot.

use std::fmt::Write as _;

use atomos_config::Config;
use atomos_config::schema::at;
use atomos_modulekit::{Build, Error, Generated, Module, Place, Rootfs, Step};

use crate::systemfile::{self, SystemFile, SystemLink};

/// The name the configuration and the build log use.
pub const ID: &str = "identity";

/// The file every tool on the system reads. `/etc/os-release` is a symbolic
/// link to it, so writing this writes both.
const OS_RELEASE: &str = "/usr/lib/os-release";

/// Who systemd thinks this machine is. Empty here, on purpose.
pub(crate) const MACHINE_ID: &str = "/etc/machine-id";

/// Where D-Bus wrote the same thing before systemd existed.
///
/// No package owns this file on a Debian machine: `dbus`'s maintainer script
/// makes it with `dbus-uuidgen --ensure`, which inside the build sandbox means
/// one identity for every machine built from that configuration. Found by a
/// test that installed `dbus` and looked.
pub(crate) const DBUS_MACHINE_ID: &str = "/var/lib/dbus/machine-id";

/// Empty this image's machine id, wherever it came from.
///
/// Called here, and again by [`crate::apt`] after anything is installed: the
/// base image ships one, and a maintainer script that runs
/// `systemd-machine-id-setup` makes another — inside the build sandbox, which
/// is not a machine. Both are the same mistake and this is the one answer to
/// it.
///
/// Empty rather than absent, because empty is what systemd reads as "make one
/// on the first boot"; an absent file is a machine that may decide the
/// identity is transient instead.
///
/// **And D-Bus's own copy**, which is a different file with the same problem:
/// it becomes a link to the one above, so that whatever still reads the legacy
/// path reads this machine's identity rather than the sandbox's. A link carries
/// no identity; the file it points at is written on the first boot.
///
/// # Errors
///
/// [`Error::Tree`] naming the path.
pub fn forget_the_machine(image: &mut Rootfs) -> Result<(), Error> {
    // The mode systemd ships, so that nothing but the first boot writes it --
    // and the one write here that does not go through `systemfile`, whose
    // files are 0644 with no argument to say otherwise. This is not a file
    // that describes the system; it is the absence of an identity.
    image
        .write(MACHINE_ID, b"", 0o444)
        .map_err(|source| Error::tree(ID, "emptying the machine id", source))?;

    // Only where something made one: an image with no D-Bus in it has no reason
    // to carry a link into `/etc` for a program it does not have.
    if image.exists(DBUS_MACHINE_ID) {
        // Taken away first: the tree refuses to replace a file with a link
        // silently, which is the right refusal everywhere else and exactly what
        // is meant here.
        image
            .remove(DBUS_MACHINE_ID)
            .map_err(|source| Error::tree(ID, "taking D-Bus's machine id away", source))?;
        systemfile::link(
            image,
            &SystemLink {
                path: DBUS_MACHINE_ID.to_owned(),
                target: MACHINE_ID.to_owned(),
                because: "D-Bus reads the machine id systemd makes on the first boot, rather \
                          than one made in the build"
                    .to_owned(),
            },
        )?;
    }
    Ok(())
}

/// Where the image says how it reaches its machine.
const TARGET: &str = "/etc/atomos/target";

/// The key this module always owns. A line starting with it is replaced.
///
/// `PRETTY_NAME` is the other one and it is **conditional**: it is replaced
/// only where the configuration has a description to put there. A build that
/// says nothing about itself keeps the distribution's, because a boot menu
/// with an empty entry is worse than one naming the distribution.
const OURS: &str = "IMAGE_ID=";

/// The module.
#[derive(Debug)]
pub struct Identity;

impl Module for Identity {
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
        &[systemfile::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // What it says lives in the release file it rewrites, and it makes the
        // machine forget the build's identity -- both of which a package's
        // own scripts touch too, so they are what it reads as well.
        let mut step = Step::new(ID, format!("say this image is {}", config.name.value))
            .reads(Place::path(OS_RELEASE))
            .reads(Place::path(DBUS_MACHINE_ID))
            .writes(Place::path(OS_RELEASE))
            .writes(Place::path(TARGET))
            .writes(Place::path(MACHINE_ID))
            .writes(Place::path(DBUS_MACHINE_ID))
            .declared("name", at(&config.name))
            .with("name", &config.name.value)
            // In the step because it decides what is written: an image that
            // changed how it reaches its machine is a different image, and one
            // served from the cache with the previous answer would tell the
            // first boot the wrong thing.
            .with("target", config.target_or_default().as_str());
        if let Some(description) = &config.description {
            step = step.with("description", &description.value);
        }
        Ok(vec![step])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let Some(name) = step.inputs.get("name") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no name in it, which the planner does not produce -- \
                          every configuration has a name, because the schema refuses one without"
                    .to_owned(),
            });
        };

        // What the distribution said, minus the lines this module owns. A file
        // that is not there is not an error: what matters is what comes out,
        // and a base image without one would simply have nothing to keep.
        let inherited: String = build
            .image
            .read(OS_RELEASE)
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .unwrap_or_default();

        let described = step.inputs.get("description");
        let mut contents = String::with_capacity(inherited.len() + 128);
        for line in inherited.lines() {
            if line.starts_with(OURS) {
                continue;
            }
            if described.is_some() && line.starts_with("PRETTY_NAME=") {
                continue;
            }
            contents.push_str(line);
            contents.push('\n');
        }

        if let Some(description) = described {
            let _ = writeln!(
                contents,
                "PRETTY_NAME={}",
                atomos_config::schema::os_release_quoted(description)
            );
        }
        let _ = writeln!(contents, "IMAGE_ID={name}");

        systemfile::install(
            build.image,
            &SystemFile {
                path: OS_RELEASE.to_owned(),
                contents,
                because: "name and description, which is how an image nobody has the \
                          configuration for still says what it is"
                    .to_owned(),
            },
        )?;

        let Some(target) = step.inputs.get("target") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no target in it, which the planner does not produce -- \
                          every configuration has one, defaulted where it says nothing"
                    .to_owned(),
            });
        };
        // A value rather than a configuration file: one word our own first
        // boot reads, so no header. The claim compares the whole file, because
        // "how does this image reach its machine" has one answer.
        systemfile::install_value(
            build.image,
            &SystemFile {
                path: TARGET.to_owned(),
                contents: target.clone(),
                because: "how this image reaches its machine, which the first boot reads"
                    .to_owned(),
            },
        )?;

        forget_the_machine(build.image)
    }
}
