// SPDX-License-Identifier: Apache-2.0

//! The unit that finds what the machine draws with before the session's
//! drawing units start (`atomos-drawing`), and its account, laid by a step
//! of their own.

use atomos_config::error::Location;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Device, Kind, Memory, Network, ProgramManifest, Restart, SOFTWARE_RASTERISER, User,
};

use super::{DRAWING, DRAWING_FILE, DRAWING_MEMORY, DRAWING_PART, ID, PART, SESSION};
use crate::account::{self, Account};
use crate::systemd::{self, Service, Starts};

/// The step that lays the drawing unit and makes its account, declared by
/// the block at `declared`: the four account files read to choose its ids,
/// and written with its lines.
pub(super) fn drawing_step(person: &str, declared: Location) -> Step {
    let step = Step::new(
        ID,
        "Install the unit that finds what the machine draws with",
        crate::limits::WRITES,
    );
    let step = account::DATABASES.iter().fold(step, |step, file| {
        step.reads(Place::path(file)).writes(Place::path(file))
    });
    systemd::written_by(&drawing_unit())
        .into_iter()
        .fold(step, Step::writes)
        .declared("desktop", declared)
        .with("person", person.to_owned())
        .with(PART, DRAWING_PART)
}

/// The drawing unit, and the account it runs as.
pub(super) fn drawing_laid(build: &mut Build<'_>) -> Result<(), Error> {
    account::install(
        build.image,
        &Account::service(&atomos_config::accounts::DRAWING),
    )?;
    systemd::install(build.image, ID, &drawing_unit())
}

/// The unit that finds what the machine draws with before the session's
/// drawing units start, and writes it to [`DRAWING_FILE`]: the compositor's
/// own program, `--drawing`, deciding alone -- the compositor draws on the
/// card logind hands it and decides nothing -- by the card's render node,
/// opened as an account of its own in the render group, and a renderer made
/// on it -- and waiting, at most ten seconds and only while the machine
/// boots, for a GPU's card where none is there yet or the firmware's
/// framebuffer stands alone. Once its file is written it tells systemd it
/// is ready, and the session starts; it holds the render node it opened
/// until the compositor has the card, then exits -- the kernel puts its
/// console's own picture on the screen at a DRM device's last close, which
/// its exit before the compositor's open would be. A session that fails for
/// good no longer needs it, and systemd stops it (`StopWhenUnneeded=`): the
/// last close then gives the screen to the consoles. Having exited, it runs
/// again with each start of the session's unit, which requires it -- a
/// restart of its own among them: the session's unit restarts directly
/// (`RestartMode=direct`), which propagates no restart to a unit part of
/// it, but its start job pulls in a start job of each unit it requires, and
/// starting an exited unit runs it. Its file outlasts the run
/// (`RuntimeDirectoryPreserve=`), which a user of the moment may not keep
/// (§12b): it runs as an account of its own.
pub(super) fn drawing_unit() -> Service {
    let session = format!("{SESSION}.service");
    // No network: udev says over netlink that a card came, in the
    // machine's own network namespace alone; it tells systemd it is ready
    // over a local socket (`Kind::Holding`).
    let mut program = ProgramManifest::new(
        DRAWING,
        "What the atomos Desktop draws with: its GPU, or Mesa's software rasteriser",
    )
    .reaching(Network::Kernel);
    program.start = vec![
        atomos_programs::COMPOSITOR.path.to_owned(),
        "--drawing".to_owned(),
        DRAWING_FILE.to_owned(),
    ];
    program.kind = Kind::Holding;
    // Its wait for a card, ten seconds at most, and a renderer made, bounded
    // until it is ready: a renderer that never comes fails it, and the
    // session's start with it, rather than leave the session waiting. Its
    // hold after that is unbounded: it ends at the compositor's open, or
    // at systemd's stop once nothing needs it. Never started again by
    // itself: the session's next start runs it.
    program.limits.time = Some("30s".to_owned());
    // Throttled above what Mesa holds, never ended for it; its threads --
    // the rasteriser's one a processor up to its most -- and room.
    program.limits.memory = Some(Memory::Throttled(DRAWING_MEMORY));
    program.limits.tasks = Some(128);
    program.restart = Restart::Never;
    program.user = User::Fixed(DRAWING.to_owned());
    program.groups.push("render".to_owned());
    program.devices.push(Device::GraphicsCompute);
    program.directories.runtime.push(DRAWING.to_owned());
    program.directories.runtime_preserved = atomos_program_manifest::Preserved::Yes;
    // The renderer it makes to ask Mesa: on a render node Mesa has no
    // driver for, its software rasteriser answers, which here, as in the
    // session's units, must not compile code.
    let (name, value) = SOFTWARE_RASTERISER;
    program.environment = [(name, value.to_owned())].into_iter().collect();
    let mut service = Service::declared(program);
    // Started once by each start of the session, however often that comes:
    // the session's own start limit is the one that ends a crash loop, its
    // unit then failed for good (decision 0269). A limit of its own would
    // end the loop first, by dependency, and leave the session's unit
    // waiting to restart, failed never. Its failure -- a driver that
    // crashes or hangs as the renderer is made -- fails the session's start
    // job by dependency, which systemd answers with the session's
    // `OnFailure=` as it answers a failure of the session's own (src/core/job.c,
    // `job_finish_and_invalidate`): the consoles, never the logo left
    // standing.
    service.starts = Starts::Unlimited;
    service
        .after
        .push("systemd-user-sessions.service".to_owned());
    service.before.push(session);
    service
}
