// SPDX-License-Identifier: Apache-2.0

//! The desktop's scan service (decision 0224): its account, its unit and
//! its socket, laid by a step of their own.

use atomos_config::error::Location;
use atomos_config::schema::desktop::SCAND_SOCKET;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{Kind, Limits, Memory, Network, ProgramManifest, User, spared};

use super::{ID, PART, SCANS_PART};
use crate::account::{self, Account};
use crate::apt;
use crate::systemd::{self, Framing, Listening, Service};

/// The packages the scan service needs: OpenSSL, which it links -- the
/// TLS a scanner is spoken to over, held to the key a person confirmed
/// (decision 0224).
pub const SCAN_PACKAGES: [&str; 1] = ["libssl3t64"];

/// The scan service's unit's name, without `.service`: its socket's and its
/// account's too.
pub const SCAN_SERVICE: &str = atomos_config::accounts::SCANNER.name;

/// What the scan service may hold in memory at most: SC-5's 48 MiB of a
/// scan at its largest, and room above it. A page is never held whole: it
/// is read from the scanner 64 KiB at a time (`atomos-escl`'s client) and
/// written into the app's pipe 4 KiB at a time (the service's `PIECE`);
/// the service's peak in the desktop machine's scans is measurement 0328's.
/// An end, above its throttle ([`SCAN_HELD`]): what a scanner of the local
/// network answers is its own to write, and the bound holds what a hostile
/// one can make the service hold.
const SCAN_MEMORY: u64 = 64 << 20;

/// The most the scan service held over every scan of the desktop machine's
/// runs, in bytes (measurement 0328, its third run): what its unit is
/// throttled above, with a quarter to spare (decision 0411 item 8), so that
/// a scan larger than any measured slows it before anything ends it at
/// [`SCAN_MEMORY`].
const SCAN_HELD: u64 = 8_384_512;

/// How many tasks the scan service may have: twice the threads it runs at
/// most as it counts them (`atomos_scand::serving::MOST_THREADS`). The
/// service counts a thread out as its work ends, a moment before the
/// kernel does, so the threads counted and as many again that have only
/// their exit left are the most it meets; a limit of the count alone would
/// end the service in that moment. A thread past the limit is the
/// service's end (its `serving`), and systemd starts it again at the next
/// connection.
const SCAN_THREADS: usize = 2 * atomos_scand::serving::MOST_THREADS;

/// The step that installs the scan service, its socket and its account,
/// declared by the block at `declared`: one for the machine, carried with
/// the session's `person`, as the alarms' broker's is.
pub(super) fn scans_step(person: &str, declared: Location) -> Step {
    let installing = apt::installing(
        Step::new(
            ID,
            "Install the scan service, its socket and its account",
            crate::limits::INSTALLS,
        ),
        SCAN_PACKAGES.iter().copied(),
    );
    // The four account files it reads to choose the account's ids and
    // writes its lines into.
    let step = account::DATABASES.iter().fold(installing, |step, file| {
        step.reads(Place::path(file)).writes(Place::path(file))
    });
    systemd::written_by(&scan_service())
        .into_iter()
        .fold(step, Step::writes)
        .declared("desktop", declared)
        .with("person", person.to_owned())
        .with(PART, SCANS_PART)
}

/// The scan service (decision 0224): an account of its own, which owns the
/// scanners' keys a person confirmed in its state directory
/// (`atomos_scand::keys::FILE`), with no capability; started by its
/// socket's first connection and handed the socket -- a stream, Varlink's
/// messages framing themselves -- everyone's to connect to, as it judges
/// each caller by the kernel's word itself (`SO_PEERCRED`, decision 0216).
/// It reaches the local networks alone over IP: their addresses, and the
/// multicast DNS groups a browse asks at, each `atomos_scand::found`'s --
/// and netlink, which glibc asks the interfaces' names over -- and no
/// device: a `/dev` of its own. Nothing wants it: its socket starts it, and
/// it ends after a minute nobody asked.
#[must_use]
pub fn scan_service() -> Service {
    let mut program = ProgramManifest::new(
        SCAN_SERVICE,
        "Scan with the scanners of the local networks, for the desktop's apps",
    )
    .program(&atomos_programs::SCAND, &[])
    .reaching(Network::Local {
        networks: atomos_scand::found::LOCAL_NETWORKS.as_slice(),
        groups: &atomos_scand::found::MDNS_GROUPS,
    });
    program.kind = Kind::Notify;
    program.user = User::Fixed(SCAN_SERVICE.to_owned());
    program.netlink = true;
    // No device of the machine's: a /dev of its own, with the pseudo
    // devices in it alone.
    program.private_devices = true;
    program.directories.state = vec![SCAN_SERVICE.to_owned()];
    program.limits = Limits {
        memory: Some(Memory::Ended {
            high: spared(SCAN_HELD),
            most: SCAN_MEMORY,
            parses: "what the scanners of the local networks answer",
        }),
        tasks: u32::try_from(SCAN_THREADS).ok(),
        ..Limits::default()
    };
    let mut service = Service::declared(program);
    // The program and its socket from one source, the configuration's,
    // which names both for the expectations of the finished image: a unit
    // that took one from the configuration and the other from the program
    // would be held to two lists, which the desktop's test holds equal to
    // the program's own (`atomos_scand::serving`).
    service.listening = Some(Listening {
        path: SCAND_SOCKET.to_owned(),
        mode: 0o666,
        owner: None,
        framing: Framing::Stream,
    });
    service
}

/// The scan service laid into the image: its account, then its unit and
/// its socket.
pub(super) fn scans_laid(build: &mut Build<'_>) -> Result<(), Error> {
    account::install(
        build.image,
        &Account::service(&atomos_config::accounts::SCANNER),
    )?;
    systemd::install(build.image, ID, &scan_service())
}
