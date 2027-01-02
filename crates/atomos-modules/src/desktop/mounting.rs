// SPDX-License-Identifier: Apache-2.0

//! The media service (the coordinator's R31-11, D-20261223-1107: atomos's
//! own, no udisks2) and its mounter, laid by a step of their own wherever
//! the Desktop root takes `atomos-hotplug`: a person's stick or card
//! mounted, unmounted and ejected for the person at the seat.
//!
//! Two processes, as the coordinator ruled on 2026-12-30, so that each
//! holds its decision without an exception:
//!
//! - **the media service**, `atomos-hotplug media --seat seat0`, an
//!   account of its own with no capability, in the machine's network
//!   namespace -- udev announces a block device on its netlink group there
//!   alone --, owning its name on the system bus and asking logind who is
//!   present: what is mounted, for whom, and who may ask;
//! - **the mounter**, `atomos-hotplug mounter`, root for its case
//!   ([`Root::Mounter`]), with `CAP_SYS_ADMIN` and `CAP_CHOWN` alone, in
//!   the machine's mount namespace ([`Mounting::TheMachines`]) -- a mount
//!   made in a namespace of the unit's own never reaches Files --, opening
//!   no socket of any family: systemd hands it the one it listens on,
//!   which only the media service's account may connect to (`0600`), so
//!   no manager's socket is in its reach (decision 0327).

use atomos_config::error::Location;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Capability, Device, Directories, Enforcement, Exception, Kind, Limits, Mounting, Network,
    Preserved, ProgramManifest, Recovery, Restart, Root, User,
};

use super::{ID, MEDIA_PART, PART};
use crate::account::{self, Account};
use crate::systemd::{self, Framing, Listening, Service, Stage};
use crate::systemfile::{self, SystemFile};

/// The media service's unit's name, without `.service`, and its account.
pub const MEDIA_SERVICE: &str = atomos_config::accounts::MEDIA.name;

/// The mounter's unit's name, without `.service`: its socket's too.
pub const MOUNTER_SERVICE: &str = "atomos-media-mounter";

/// The system bus's policy of the media service's name: its account owns
/// it, and everybody may call it.
pub const MEDIA_POLICY: &str = "/usr/share/dbus-1/system.d/atomos-media.conf";

/// The waits before the media service is started again after a failure:
/// from a second to a minute, as the realtime grant's.
const MEDIA_RECOVERY: Recovery = Recovery {
    first: "1s",
    steps: 6,
    last: "1min",
};

/// The step that installs the media service, its mounter and the
/// mounter's socket, the service's account and its name's policy, declared
/// by the block at `declared`: one for the machine, carried with the
/// session's `person`, as the realtime grant's is.
pub(super) fn media_step(person: &str, declared: Location) -> Step {
    // The media service and the mounter's socket start at boot, which the
    // preset decides.
    let step = systemd::presets::deciding(Step::new(
        ID,
        "Install the media service, which mounts a person's sticks and cards, and its mounter",
        crate::limits::INSTALLS,
    ));
    // The four account files it reads to choose the account's ids and
    // writes its lines into.
    let step = account::DATABASES.iter().fold(step, |step, file| {
        step.reads(Place::path(file)).writes(Place::path(file))
    });
    systemd::written_by(&media_service())
        .into_iter()
        .chain(systemd::written_by(&mounter()))
        .fold(step, Step::writes)
        .writes(Place::path(MEDIA_POLICY))
        .declared("desktop", declared)
        .with("person", person.to_owned())
        .with(PART, MEDIA_PART)
}

/// What the media service and its mounter read of a drive: the kernel's
/// block devices and the devices beneath them in sysfs -- their numbers,
/// sizes, partitions, whether removable, their SCSI disk and USB device --,
/// the USB devices by their ports, and udev's record of each, which names
/// its file system's type and label. The USB devices are read beneath the
/// buses whole: `/sys/bus/usb` is there only once the kernel's USB core is
/// loaded, and a path a unit names that is not there fails its start
/// (`ReadOnlyPaths=`, systemd.exec(5)).
const FACTS: [&str; 4] = [
    "/sys/class/block",
    "/sys/devices",
    "/sys/bus",
    "/run/udev/data",
];

/// What the media service reads beside them to judge who asks it, a
/// person in front of the machine (decision 0216, `Rule::ActiveLocalUser`):
/// logind's records of the people and their sessions, and the people's
/// sessions' control groups.
const CALLERS: [&str; 3] = [
    "/run/systemd/users",
    "/run/systemd/sessions",
    "/sys/fs/cgroup/user.slice",
];

/// The media service: `atomos-hotplug media --seat seat0`, its own
/// account, no capability; the machine's network namespace, netlink for
/// udev's announcements and local sockets for the system bus and the
/// mounter's socket, and no other family; its runtime directory, where the
/// latch of the seat's lock is kept, kept until the machine stops, so that
/// a restart forgets no lock it heard. It tells systemd it is up once its
/// first round learned what is there, and starts with the machine: a stick
/// plugged in while a person is present is mounted whether or not anybody
/// asks the service anything.
#[must_use]
pub fn media_service() -> Service {
    Service::declared(ProgramManifest {
        kind: Kind::Notify,
        user: User::Fixed(MEDIA_SERVICE.to_owned()),
        // What it lists of the drives (FACTS), read again at every round,
        // and who asks it (CALLERS).
        readable: FACTS
            .iter()
            .chain(&CALLERS)
            .map(|path| (*path).to_owned())
            .collect(),
        apparmor: Enforcement::Enforced,
        restart: Restart::Recovering(MEDIA_RECOVERY),
        directories: Directories {
            runtime: vec![MEDIA_SERVICE.to_owned()],
            runtime_preserved: Preserved::Yes,
            ..Directories::default()
        },
        // One process, one thread; and the system bus's largest call it
        // may be asked, held whole.
        limits: Limits {
            memory: Some("96M".to_owned()),
            tasks: Some(2),
            ..Limits::default()
        },
        ..ProgramManifest::new(
            MEDIA_SERVICE,
            "Mount a person's sticks and cards for the person at the screen",
        )
        .program(&atomos_programs::HOTPLUG, &["media", "--seat", "seat0"])
        .reaching(Network::KernelAndUnix)
    })
    .at_boot(
        Stage::MultiUser,
        "a stick plugged in while a person is present is mounted for them, whether or not \
         anything asks the media service",
    )
}

/// The mounter: `atomos-hotplug mounter`, root for its case
/// ([`Root::Mounter`]) with `CAP_SYS_ADMIN` and `CAP_CHOWN` alone, in the
/// machine's mount namespace ([`Mounting::TheMachines`]); the disks and the
/// optical drives' discs its device policy admits -- the kernel holds a
/// mount's opening of its block device to the device policy of the process
/// that mounts --; no socket of its own, started by the first connection to
/// the one systemd listens on for it and handed it, records
/// (`SOCK_SEQPACKET`), which only the media service's account may connect
/// to.
#[must_use]
pub fn mounter() -> Service {
    let mut service = Service::declared(ProgramManifest {
        kind: Kind::Exec,
        user: User::Root(Root::Mounter),
        mounting: Mounting::TheMachines {
            beneath: atomos_media_interface::PLACE,
            types: &atomos_media_interface::KERNEL_TYPES,
        },
        // What it finds of a drive itself before it mounts or lets it go
        // (FACTS), held by its profile alone: its unit says no path, as
        // ReadOnlyPaths= would give it a mount namespace of its own.
        readable: FACTS.iter().map(|path| (*path).to_owned()).collect(),
        apparmor: Enforcement::Enforced,
        capabilities: vec![Capability::Administer, Capability::ChangeOwner],
        devices: vec![Device::Disks, Device::OpticalDiscs],
        limits: Limits {
            memory: Some("32M".to_owned()),
            tasks: Some(2),
            ..Limits::default()
        },
        ..ProgramManifest::new(
            MOUNTER_SERVICE,
            "Mount and unmount a person's sticks and cards as the media service asks",
        )
        .program(&atomos_programs::HOTPLUG, &["mounter"])
        .reaching(Network::None)
        // Its walls stop where a mount would no longer reach the machine
        // (D-20261231-1857-5, CONTRIBUTING §15.22).
        .excepted(Exception::MachineMounts)
    });
    service.listening = Some(Listening {
        path: atomos_media_interface::MOUNTER.to_owned(),
        mode: 0o600,
        owner: Some(MEDIA_SERVICE.to_owned()),
        framing: Framing::Records,
    });
    service
}

/// The system bus's policy of the media service's name: its account alone
/// may own it, and every account may call it -- who is answered is the
/// service's to judge, by the account the bus names for the caller. The
/// system bus reads such a file as XML, so its origin is said in an XML
/// comment.
#[must_use]
pub fn media_policy() -> String {
    format!(
        "<!-- Written by atomos: who may own and call the media service's name on the \
         system bus (the coordinator's R31-11). Changes here are replaced on the next \
         build. -->\n\
         <busconfig>\n\
         \x20 <policy user=\"{MEDIA_SERVICE}\">\n\
         \x20   <allow own=\"{name}\"/>\n\
         \x20 </policy>\n\
         \x20 <policy context=\"default\">\n\
         \x20   <allow send_destination=\"{name}\"/>\n\
         \x20 </policy>\n\
         </busconfig>\n",
        name = atomos_media_interface::NAME.word()
    )
}

/// The media service laid into the image: its account, its unit, the
/// mounter's unit and socket, and the bus's policy of its name.
pub(super) fn media_laid(build: &mut Build<'_>) -> Result<(), Error> {
    account::install(
        build.image,
        &Account::service(&atomos_config::accounts::MEDIA),
    )?;
    systemd::install(build.image, ID, &media_service())?;
    systemd::install(build.image, ID, &mounter())?;
    // XML, which a line of `#` would make no configuration at all: the
    // policy says its origin in a comment of its own.
    systemfile::install_value(
        build.image,
        &SystemFile {
            path: MEDIA_POLICY.to_owned(),
            contents: media_policy(),
            because: "who may own and call the media service's name on the system bus \
                      (desktop)"
                .to_owned(),
        },
    )
}
