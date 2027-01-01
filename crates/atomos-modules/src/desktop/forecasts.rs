// SPDX-License-Identifier: Apache-2.0

//! The Weather's forecast service (decision 0206): its unit, its socket
//! and its hourly timer, laid by a step of their own where the desktop
//! takes the Weather.
//!
//! **What it keeps, and for how long.** Every person's apps may connect
//! (the socket's mode is `0666`): the Weather, its search provider and the
//! central search, in every session, each under its own uid. What they may
//! ask is two methods for the cell of a position, and the service answers
//! each with a forecast or why none; it sends nothing of a person to MET
//! Norway but the cell's centre, of two decimals. It keeps, in its state
//! directory, readable by itself alone and on the machine's writable
//! layer, which is memory, so that nothing of it outlives a start of the
//! machine (decision 0094's rebuilt places):
//!
//! - each person's forecasts apart, in a directory named by the person's
//!   uid and account: each cell the person asked, for a day after the
//!   person last asked for it, taken away then by the service's next start,
//!   which the hourly timer makes; a person's forecasts are never read for
//!   another, and a directory no account of the machine has is taken away
//!   at the next start;
//! - for an hour, each cell asked of MET for a person, which bounds a
//!   person to 40 cells an hour and the machine to 60 requests;
//! - a person's wait for a cell after a failure, and MET's last request to
//!   wait, which names no cell.
//!
//! Its journal names no cell and no user. It bounds every caller: 8
//! connections, 4 of one user (`atomos_forecasts_interface::ceilings`), 4
//! KiB a call.

use atomos_config::error::Location;
use atomos_config::schema::desktop::FORECASTS_SOCKET;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Accounts, Alone, Enforcement, Kind, Limits, Network, ProgramManifest, Trust, User,
};

use super::{FORECASTS_PART, ID, PART};
use crate::apt;
use crate::systemd::{self, First, Framing, Listening, Service, Timer};

/// The forecast service's unit's name, without `.service`: its socket's
/// and its timer's too.
pub const FORECASTS_SERVICE: &str = atomos_programs::FORECASTS.name;

/// The most memory the forecast service may hold: the service's own
/// measured ceiling, `atomos_forecasts_interface::ceilings::MEMORY_MEBIBYTES`, written
/// here again so that the build links no program of the desktop's -- linked,
/// its Varlink and HTTPS client would turn features on beneath the command
/// line's epoch, as the power service's would -- and held equal to it by
/// the desktop's test.
pub const FORECASTS_MEMORY: &str = "96M";

/// The most tasks the forecast service may have: the service's own,
/// `atomos_forecasts_interface::ceilings::TASKS`, written here again and
/// held equal to it alike.
pub const FORECASTS_TASKS: u32 = 25;

/// When its timer starts it, as `OnCalendar=` says it: every hour, so that
/// each start's sweep takes away what a person last asked for a day ago
/// within the hour after, also on a machine where nobody opens the Weather
/// again (decision 0206, point 2).
const EVERY: &str = "hourly";

/// How far each start the timer makes is put off at random: a minute. The
/// timer asks MET nothing, so no fleet's starts need spreading; a
/// person's forecasts stay at most an hour and a minute past their day.
const SPREAD: &str = "1min";

/// The packages the forecast service needs: OpenSSL and zlib, which it
/// links -- the TLS MET is asked over, and MET's answer unpacked -- and the
/// machine's trust store, which MET's certificate is judged by (Q-237).
pub const FORECASTS_PACKAGES: [&str; 3] = ["libssl3t64", "zlib1g", "ca-certificates"];

/// The step that installs the forecast service, its socket and its timer,
/// declared by the block at `declared`: one for the machine, carried with
/// the session's `person`, as the scan service's is.
pub(super) fn forecasts_step(person: &str, declared: Location) -> Step {
    written()
        .into_iter()
        .fold(
            apt::installing(
                Step::new(
                    ID,
                    "Install the Weather's forecast service, its socket and its hourly timer",
                    crate::limits::INSTALLS,
                ),
                FORECASTS_PACKAGES.iter().copied(),
            ),
            Step::writes,
        )
        .declared("desktop", declared)
        .with("person", person.to_owned())
        .with(PART, FORECASTS_PART)
        .with("packages", FORECASTS_PACKAGES.join(" "))
}

/// Every place the step writes: the units, and the timer's link of
/// `timers.target`.
fn written() -> Vec<Place> {
    let mut places = systemd::written_by(&forecast_service());
    places.push(Place::path(format!(
        "{}/{FORECASTS_SERVICE}.timer",
        systemd::DIRECTORY
    )));
    places.push(Place::path(format!(
        "{}/timers.target.wants/{FORECASTS_SERVICE}.timer",
        systemd::DIRECTORY
    )));
    places
}

/// The forecast service (decision 0206): a user of the moment, the one
/// process that speaks to MET Norway, over IPv4 alone -- IPv6 is off as a
/// stack on every atomos machine -- with its forecasts in its state
/// directory, its own alone to enter; started by its socket's first
/// connection and handed the socket -- a stream, Varlink's messages
/// framing themselves -- everyone's to connect to, as it judges each
/// caller by the kernel's word itself (`SO_PEERCRED`, decision 0216); and
/// started every hour by its timer, whose start sweeps. Each run ends by
/// itself, after a minute nobody asked or an hour's serving
/// (`atomos_forecasts::program::SERVING`): a run the timer waits for
/// nobody, and nothing wants it. Its ceilings are the program's own
/// ([`FORECASTS_MEMORY`], [`FORECASTS_TASKS`]).
#[must_use]
pub fn forecast_service() -> Service {
    let mut program = ProgramManifest::new(
        FORECASTS_SERVICE,
        "The weather forecasts of the desktop, MET Norway's",
    )
    .program(&atomos_programs::FORECASTS, &[])
    .reaching(Network::Ipv4);
    // MET's name asked of the machine's resolver, and its server trusted
    // by the machine's store: what `atomos_https::Client::new` asks with,
    // which its profile grants, read only (decision 0323, amended
    // 2026-12-30).
    program.trust = Trust::SystemStore;
    // The persons it holds forecasts for, the machine's accounts, read at
    // its start (decision 0206): `/etc/passwd`, read only, in its profile
    // (decision 0323, amended 2026-12-30).
    program.accounts = Accounts::Read;
    program.kind = Kind::Batch;
    program.user = User::Dynamic;
    // No device of the machine's: a /dev of its own, with the pseudo
    // devices in it alone.
    program.private_devices = true;
    program.directories.state = vec![FORECASTS_SERVICE.to_owned()];
    program.directories.alone = Alone {
        state: true,
        ..Alone::default()
    };
    program.limits = Limits {
        memory: Some(FORECASTS_MEMORY.to_owned()),
        tasks: Some(FORECASTS_TASKS),
        ..Limits::default()
    };
    // Its own profile, enforced: the service never runs unconfined
    // (roadmap M4.9; the coordinator's ruling of 2026-12-30 00:38 -- a new
    // unit brings its own profile, never a row of the unprofiled units).
    program.apparmor = Enforcement::Enforced;
    let mut service = Service::declared(program);
    // MET's name asked of the machine's resolver, which is up before
    // `nss-lookup.target` (systemd.special(7)).
    service.after = vec!["nss-lookup.target".to_owned()];
    // The socket from one source, the configuration's, which names it for
    // the expectations of the finished image too; the desktop's test holds
    // it equal to the interface's own (`atomos_forecasts_interface::SOCKET`).
    service.listening = Some(Listening {
        path: FORECASTS_SOCKET.to_owned(),
        mode: 0o666,
        owner: None,
        framing: Framing::Stream,
    });
    service
}

/// The forecast service laid into the image: its unit and its socket, and
/// its timer, enabled for `timers.target`.
pub(super) fn forecasts_laid(build: &mut Build<'_>) -> Result<(), Error> {
    let service = forecast_service();
    systemd::timer(
        build.image,
        ID,
        &Timer {
            service: &service,
            description: "Start the weather forecasts' service every hour, which sweeps what \
                          each person asked a day ago",
            calendar: EVERY,
            spread: SPREAD,
            first: First::AtItsDate,
        },
    )
}
