// SPDX-License-Identifier: Apache-2.0

//! `identity` — what an image says it is, to anybody who has only the image.
//!
//! A machine that somebody inherits, or finds in a rack, has no configuration
//! file beside it. What it has is `/usr/lib/os-release`, which every tool on a
//! Linux system reads and which a boot menu shows. So the system says there
//! what it is: **atomos, with atomos's version** (the owner, 2026-12-23
//! 04:09; M24.56) -- and the build's `name`, which image of it this is;
//! and `/etc/os-release` is made the link to it, whatever the root held
//! there, which the claim `identity:os_release` holds.
//!
//! ## The system's statement, whole
//!
//! [`statement`] is the file, written whole: `NAME` and `ID` atomos's,
//! `VERSION_ID` the release of atomos that built it
//! ([`os_release::VERSION`], the one version every program of the release
//! says), `PRETTY_NAME` the two together, `IMAGE_ID` the configuration's
//! name, `HOME_URL` where atomos is described and `BUG_REPORT_URL` where a
//! defect of it is reported, the project's one contact address (Q-420).
//! `IMAGE_ID` sorts no boot entry: every version's entry says the one sort
//! key of every machine's, `atomos`, so that a renamed machine starts its
//! newest version (`atomos_image::entries::SYSTEM_SORT_KEY`, decision 0067
//! amended 2026-12-30).
//! Nothing of what the packages' base said about itself is kept -- no
//! `ID_LIKE`, no codename, no Debian line: the image is atomos's, whatever
//! it was assembled from. *(Amended
//! 2026-12-23 by the owner's 04:09: until then the distribution's `ID`,
//! `VERSION_ID` and URLs were kept, "because that is still true".)* Which
//! Debian the packages are is what `base-files` says in
//! `/etc/debian_version`, which the build holds to the one Debian it builds
//! on (decision 0044) -- not the system's name.
//!
//! The **image's version**, the moment of the build's locked inputs, is not
//! written here either: the build stamps it as `IMAGE_VERSION` into this
//! file after every module, and with it into the signed UKI's `.osrel`,
//! and nothing writes it at start (D-20261223-0641-3, decision 0078
//! amended 2026-12-23). `VERSION_ID` is atomos's, an input of the build
//! like every program of the release.
//!
//! The **`description`**, a person's name for the machine, is the machine's
//! and not the system's: `PRETTY_HOSTNAME` in `/etc/machine-info`
//! (`machine-info(5)`), which `hostnamectl` shows beside the system's name.
//!
//! ## The greeting of a login
//!
//! An SSH login, the one way in by a terminal (D-20261226-1715), is greeted
//! with `/etc/motd`, which this module writes ([`os_release::greeting`]) from
//! what it already knows -- the machine's name and its description where
//! it has one -- static, at build, so that nothing runs at a login to say
//! it (D-20261223-0745). Its last line, the system and the image's version
//! (`IMAGE_VERSION`, the version the management names an image by), is
//! not this module's: the build stamps the version into `os-release` after
//! every module, and writes that line below these then
//! (`atomos_engine::deliver::greeted`), so that the version has one writer
//! and the greeting cannot say another than `os-release`. A project that
//! greets with its own text copies it there with `replaces_atomos: true`
//! ([the files module](crate::files)); the build then adds nothing to it,
//! and the claims of the greeting are not made.
//!
//! No console has a login (D-20261226-1715), so nothing shows `/etc/issue`
//! any more, and no image is told to show `/etc/issue.net`: base-files'
//! copies of both are not unpacked ([`crate::apt`]), and this module writes
//! neither (roadmap M4.235).
//!
//! ## The files this project writes on top of a package's
//!
//! [`crate::systemfile`]'s rule is that a configuration file is not dropped on
//! top of a path a package owns, because the next upgrade fights over it.
//! `os-release` and `/etc/motd` are the exception, and it is narrow enough to
//! state in one paragraph:
//!
//! - There is **no fragment directory** a statement of the system's name could
//!   go into: `os-release` is one file by specification, and a fragment of the
//!   message of the day (`/etc/motd.d`) is shown beside the file base-files'
//!   script makes, which names Debian.
//! - They are **no longer the distribution's statement**. They answer "what
//!   is this system", and this system is atomos.
//! - Nothing upgrades in place. The image is replaced whole, so the fight the
//!   rule prevents cannot happen here.
//!
//! ## And how it reaches its machine
//!
//! `/etc/atomos/target` says `installation`, `vm` or `test_world`: how the image reached
//! its machine. Whether the **first boot** is remembered is not
//! in it — that is the pools' (Q-114), decided when the image is built — but
//! what an installer or an update may assume of the machine is.
//!
//! It is written here for the same reason `os-release` is: it is what the image
//! says about itself, to whatever reads it later — the installer and updates,
//! which do not exist yet. A claim about it does
//! ([the schema](../../../docs/schema/README.md)), which is why the file is
//! written now rather than when its readers arrive.
//!
//! So is the **floor** its machine is held to,
//! `/etc/atomos/hardware-floor` (`atomos_hardware::requirements::FLOOR_IN_IMAGE`):
//! the least the configuration alone asks of the hardware, none of what
//! depends on the UKI's size, in the two lines a manifest writes, the floor
//! at both (Q-513, decision 0099). atomos Setup holds the machine to it
//! before it installs the image, and the hardware's reader at every start
//! where the machine takes updates, so every image carries it, whichever
//! modules it has.
//!
//! ## The identity this image must *not* have
//!
//! A root laid in a build sandbox can hold a machine ID, and it is the same
//! one in every copy of it — so every machine built from one configuration would answer to the same
//! name on a DHCP lease, in a journal and to anything else that asks systemd
//! who this machine is. A machine ID belongs to the machine (master prompt
//! section 25), so the image carries an **empty** `/etc/machine-id`, which
//! systemd fills with an ID made for the boot (`machine-id(5)`).
//!
//! Empty is also why no boot of an atomos image is a first boot to systemd:
//! an empty file is rule 4 of `machine-id(5)`, "not the first boot", and
//! `ConditionFirstBoot=yes` is never met — every booted image shows
//! `systemd-firstboot.service` skipped on it (and since 2026-12-27 the unit
//! is not in the image at all, D-20261226-1715). So nothing a machine needs may
//! wait for a first boot: the unit that makes the SSH host key asks whether
//! the vault holds one instead ([`crate::ssh`]), and the units Debian's
//! packages ship on that condition — the first-boot wizard among them — do
//! not run, which is meant: an image is configured when it is built.

use std::fmt::Write as _;

use atomos_config::os_release;
use atomos_config::schema::{Config, at};
use atomos_hardware::requirements::FLOOR_IN_IMAGE;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::rootfs::{Entry, Rootfs};
use atomos_modulekit::step::Step;

use crate::systemfile::{self, SystemFile, SystemLink};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("identity");

/// The file every tool on the system reads. In the image `/etc/os-release` is
/// a symbolic link to it, so writing this writes both -- on the running
/// machine too: the build stamps the version into it after every module, and
/// into the signed UKI's `.osrel` with it, and nothing writes it at start
/// (decision 0078).
const OS_RELEASE: &str = "/usr/lib/os-release";

/// Where every tool looks for the file first, `os-release(5)`'s: the link
/// to [`OS_RELEASE`], relative so that it holds in any root the image is
/// mounted under.
const ETC_OS_RELEASE: &str = "/etc/os-release";

/// What [`ETC_OS_RELEASE`] points at.
const TO_OS_RELEASE: &str = "../usr/lib/os-release";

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
/// Called here, and again by [`crate::apt`] after anything is installed: a
/// maintainer script that runs
/// `systemd-machine-id-setup` makes another — inside the build sandbox, which
/// is not a machine. Both are the same mistake and this is the one answer to
/// it.
///
/// Empty rather than absent: an absent file, or one saying `uninitialized`,
/// is a first boot to systemd -- presets applied, the first-boot wizard
/// started -- and an image whose `/etc` is memory would have one at every
/// start. Empty is a boot that is not the first, with an ID made for it.
///
/// **And D-Bus's own copy**, which is a different file with the same problem:
/// it becomes a link to the one above, so that whatever still reads the legacy
/// path reads this machine's identity rather than the sandbox's. A link carries
/// no identity; the file it points at holds the one the machine has at boot.
///
/// # Errors
///
/// [`Error::Tree`] naming the path.
pub fn forget_the_machine(image: &mut Rootfs) -> Result<(), Error> {
    // The mode systemd ships, so that nothing writes it: the machine's ID is
    // put over it at boot -- and the one write here that does not go through
    // `systemfile`, whose files are 0644 with no argument to say otherwise.
    // This is not a file that describes the system; it is the absence of an
    // identity.
    image
        .write(MACHINE_ID, b"", 0o444)
        .map_err(|source| Error::tree(ID, "emptying the machine id", source))?;

    // Taken away first: the tree refuses to replace a file with a link
    // silently, which is the right refusal everywhere else and exactly what is
    // meant here. A path the tree cannot reach -- below a file or a link -- is
    // refused rather than taken for no copy: one there would be the identity
    // every machine built from the image shares.
    let removed = image
        .remove(DBUS_MACHINE_ID)
        .map_err(|source| Error::tree(ID, "taking D-Bus's machine id away", source))?;
    // Only where something made one: an image with no D-Bus in it has no reason
    // to carry a link into `/etc` for a program it does not have.
    if removed > 0 {
        systemfile::link(
            image,
            &SystemLink {
                path: DBUS_MACHINE_ID.to_owned(),
                target: MACHINE_ID.to_owned(),
                because: "D-Bus reads the machine id the machine has at boot, rather than \
                          one made in the build"
                    .to_owned(),
            },
        )?;
    }
    Ok(())
}

/// Where the image says how it reaches its machine.
const TARGET: &str = "/etc/atomos/target";

/// What an SSH login is greeted with, the message of the day
/// (`motd(5)`).
const MOTD: &str = "/etc/motd";

/// Where a machine's name for a person is (`machine-info(5)`).
const MACHINE_INFO: &str = "/etc/machine-info";

/// What the system says it is, `os-release(5)`, written whole: atomos, the
/// release of it, `version`, that built the image, and the image, `image`,
/// the configuration's name; the project's addresses where the system is
/// atomos's own (`os_release::addresses`). `version` is [`os_release::VERSION`]
/// wherever the module writes it; taken as an argument, so that a test holds
/// the file to any version.
#[must_use]
pub fn statement(version: &str, image: &str) -> String {
    statement_of(os_release::NAME, version, image)
}

/// [`statement`] of the system named `name`: what an own atomos writes
/// where `name` is its maker's (decision 0429), held by a test in both
/// forms.
fn statement_of(name: &str, version: &str, image: &str) -> String {
    let quoted = atomos_composition::key_value_quoted;
    let mut said = String::with_capacity(160);
    let _ = writeln!(said, "NAME={}", quoted(name));
    let _ = writeln!(said, "ID={name}");
    let _ = writeln!(said, "VERSION_ID={version}");
    let _ = writeln!(
        said,
        "PRETTY_NAME={}",
        quoted(&os_release::pretty_name_of(name, version))
    );
    let _ = writeln!(said, "IMAGE_ID={image}");
    // An own atomos names no address of the project's (decision 0429).
    for (field, address) in os_release::addresses_of(name) {
        let _ = writeln!(said, "{field}={}", quoted(&address));
    }
    said
}

/// The module.
#[derive(Debug)]
pub struct Identity;

impl Module for Identity {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[systemfile::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Identity {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // It makes the machine forget the build's identity, which a
        // package's own scripts touch too, so that is what it reads as well;
        // the files it says the system's name in it writes whole.
        let mut step = Step::new(
            ID,
            format!("Write OS identification: {}", config.name.value),
            crate::limits::WRITES,
        )
        .reads(Place::path(ETC_OS_RELEASE))
        .reads(Place::path(DBUS_MACHINE_ID))
        .writes(Place::path(OS_RELEASE))
        .writes(Place::path(ETC_OS_RELEASE))
        .writes(Place::path(MOTD))
        .writes(Place::path(TARGET))
        .writes(Place::path(MACHINE_ID))
        .writes(Place::path(DBUS_MACHINE_ID))
        .writes(Place::path(atomos_image_names::ESP))
        .declared("name", at(&config.name))
        .with("name", config.name.value.to_string())
        // In the step because it is what `VERSION_ID` says: an image built
        // by another release of atomos is another image, and one served from
        // the cache would name the release before.
        .with("version", os_release::VERSION)
        // In the step for the same reason: `HOME_URL` and `BUG_REPORT_URL`
        // are atomos's addresses, and one changed is another statement.
        .with("home", os_release::HOMEPAGE)
        .with("bug_report", os_release::bug_report_url())
        // In the step because it decides what is written: an image that
        // changed how it reaches its machine is a different image, and one
        // served from the cache with the previous answer would tell the
        // first boot the wrong thing.
        .with("target", config.target.value.word())
        // In the step because it is what the file says: a configuration
        // that asks more of the hardware is another image.
        .with("floor", hardware_floor(config))
        .writes(Place::path(FLOOR_IN_IMAGE));
        if let Some(description) = &config.description {
            step = step
                .writes(Place::path(MACHINE_INFO))
                .with("description", &description.value);
        }
        Ok(vec![step])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let given = |what: &'static str, why: &str| {
            step.inputs.get(what).ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: format!(
                    "a step with no {what} in it, which the planner does not produce -- {why}"
                ),
            })
        };
        let name = given(
            "name",
            "every configuration has a name, because the schema refuses one without",
        )?;
        let version = given("version", "every step of this module says the release")?;
        let target = given(
            "target",
            "every configuration has one, defaulted where it says nothing",
        )?;

        // A whole file, in the place of the one the base ships while a
        // package still ships one (decision 0275 point 5 (b); D-20261223-0206:
        // under the exit nothing lays one for atomos to edit).
        let os_release = systemfile::whole(
            ID,
            OS_RELEASE,
            &statement(version, name),
            "what the system is -- atomos, and the release of it -- and which image, which is \
             how an image nobody has the configuration for still says what it is",
            true,
        )?;
        systemfile::lay(build.image, ID, &os_release)?;
        // The link, in place of the distribution's: what every tool reads is
        // the image's own statement, the version the build stamps into it
        // among it, which nothing writes at start (decision 0078, amended
        // 2026-12-23). A root that holds a file there instead is refused by
        // its name, as the tree refuses a link over a file.
        systemfile::link(
            build.image,
            &SystemLink {
                path: ETC_OS_RELEASE.to_owned(),
                target: TO_OS_RELEASE.to_owned(),
                because: "what every tool reads is the image's own os-release, its version \
                          among it"
                    .to_owned(),
            },
        )?;

        // No header: a login shows every line of the file.
        let description = step.inputs.get("description");
        systemfile::install_value(
            build.image,
            &SystemFile {
                path: MOTD.to_owned(),
                contents: os_release::greeting(name, description.map(String::as_str)),
                because: "what an SSH login is greeted with: the machine, and the system it runs"
                    .to_owned(),
            },
        )?;
        if let Some(description) = description {
            systemfile::install(
                build.image,
                &SystemFile {
                    path: MACHINE_INFO.to_owned(),
                    contents: format!(
                        "PRETTY_HOSTNAME={}\n",
                        atomos_composition::key_value_quoted(description)
                    ),
                    because: "the description, the machine's name for a person".to_owned(),
                },
            )?;
        }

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

        let floor = given("floor", "every step of this module says the floor")?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: FLOOR_IN_IMAGE.to_owned(),
                contents: floor.clone(),
                because: "the least the configuration alone holds this machine to, which atomos \
                          Setup holds it to before it installs it and the hardware's reader at \
                          every start where it takes updates (Q-513, decision 0099)"
                    .to_owned(),
            },
        )?;
        // Where the machine's ID is kept, mounted over before systemd
        // starts: the image's own, as every other mount point of the root.
        let laid = build
            .image
            .put(atomos_image_names::ESP, Entry::directory(0o755));
        laid.map_err(|source| Error::tree(ID, "making the ESP's mount point", source))?;

        forget_the_machine(build.image)
    }
}

/// The floor the machine `config` describes is held to -- its
/// configuration's alone, none of what depends on the UKI's size (decision
/// 0099, amended 2026-12-26), its memory where its workload keeps a bound
/// ([`atomos_config::requirements::held_to`], decision 0152 §5 as amended
/// 2026-12-27) -- in the two lines a manifest writes, the floor at both.
fn hardware_floor(config: &Config) -> String {
    let floor = atomos_config::requirements::held_to(config);
    atomos_hardware::requirements::Requirements::new(&floor, &floor).lines()
}

#[cfg(test)]
mod tests {
    use atomos_config::os_release;

    use super::{statement, statement_of};

    /// Verifies: REQ-RELEASE-120, REQ-RELEASE-121. Technique: partition.
    /// Oracle: specification.
    ///
    /// The `os-release` atomos's own system writes and the one an own
    /// atomos writes, each by hand: os-release(5)'s fields in the module's
    /// order, `atomos (<name>) <version>` for an own name, and the
    /// project's addresses for atomos's own alone (decision 0429).
    #[test]
    fn atomos_s_own_system_and_an_own_atomos_each_say_what_they_are() {
        assert_eq!(
            statement_of("atomos", "0.1.0", "gw01"),
            format!(
                "NAME=\"atomos\"\nID=atomos\nVERSION_ID=0.1.0\n\
                 PRETTY_NAME=\"atomos 0.1.0\"\nIMAGE_ID=gw01\n\
                 HOME_URL=\"{}\"\nBUG_REPORT_URL=\"mailto:info@ts13.de\"\n",
                os_release::HOMEPAGE
            )
        );
        assert_eq!(
            statement_of("kestrel", "0.1.0", "gw01"),
            "NAME=\"kestrel\"\nID=kestrel\nVERSION_ID=0.1.0\n\
             PRETTY_NAME=\"atomos (kestrel) 0.1.0\"\nIMAGE_ID=gw01\n"
        );
        assert_eq!(
            statement("0.1.0", "gw01"),
            statement_of(os_release::NAME, "0.1.0", "gw01")
        );
    }
}
