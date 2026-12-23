// SPDX-License-Identifier: Apache-2.0

//! `atomos test <image>`: an image booted beside a machine that stands on
//! every one of its networks, and every claim it carries asked (Q-144,
//! [the plan](../../../../docs/planning/atomos-test.md)).
//!
//! The image may be any file a build wrote, on any machine: what is asked of
//! it travels in it, in its UKI's `.claims`, `.nets` and `.world`, read out
//! without booting anything. Everything that can refuse -- what this machine
//! lacks to start one, a network a virtual machine cannot be wired to --
//! refuses before the prober is built, which on a first run takes minutes.

mod admission;
mod booting;
mod breaking;
mod building;
mod concurrency;
mod connections;
mod disturbing;
mod ended;
pub(crate) mod enrolling;
mod failing_over;
pub(crate) mod fixtures;
mod flooding;
mod handing;
mod impairment;
mod kept;
mod leaving;
mod lending;
pub(crate) mod measuring;
mod needed;
mod neighbouring;
mod network_state;
mod plan;
mod pulling;
mod qemu;
pub(crate) mod record;
mod reloading;
mod report;
mod requests;
mod running;
mod sources;
mod stand_in;
mod standing;
mod steps;
mod summary;
mod switch;
mod telling;
mod timekeeping;

use std::collections::BTreeMap;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Error, anyhow, bail};
use atomos_config::expectations::wire::Provider;
use atomos_config::schema::vault::Unlock;
use atomos_config::warnings::{self, Warning};
use atomos_image::read::{self, Format};
use atomos_image::uki::{self, Section};
use atomos_output::timeline::Timed;
use atomos_output::{Outcome, Output};
use atomos_qemu::machine::{Card, Network};
use atomos_secret::SecretBox;
use atomos_test_world::claim::Claim;

use self::building::workspace;
use self::kept::Kept;
use self::neighbouring::run_beside;
use self::running::tested;
use crate::assignment::{Assigned, Assignment};
use crate::build::Afterwards;
use crate::command_line::arguments::{Borrowed, LeftOut, Report, Unbroken};
use crate::program::{Inputs, Wanted, Where, cache_root};

/// What this machine is as a test machine, which `atomos doctor`'s test
/// role judges as `atomos test` does.
pub(crate) use self::needed::host;
/// The kept runs of failed tests that expired, taken away at the end of a
/// build ([`building::expired`]).
pub(crate) use building::expired;

/// The phases of a test's steps on its timeline (`ATOMOS_TIMINGS`, roadmap
/// M15.49), what `cargo xtask scenario verify` sums a test by: the prober started,
/// the machine started, its claims asked from inside and from the networks, the
/// operator's tests, the rounds its pulls serve, the floods counted, the names
/// asked again after a reload, the services measured, the claims broken, the
/// disturbances.
const PROBER_STARTED: Timed = Timed::phase("prober");
/// The machine under test started.
const MACHINE_STARTED: Timed = Timed::phase("start");
/// Its claims asked from inside.
const ASKED_INSIDE: Timed = Timed::phase("asked-inside");
/// Its claims asked by the prober, from every network.
const ASKED_OUTSIDE: Timed = Timed::phase("asked-outside");
/// The operator's tests the prober asks.
const OPERATOR_TESTS: Timed = Timed::phase("operator-tests");
/// Its connection table counted around each flood.
const FLOODS: Timed = Timed::phase("floods");
/// Each lease's name asked again once it reloaded its resolver.
const RELOADS: Timed = Timed::phase("reloaded");
/// Its services stopped and what of their code ran read, in a coverage run.
const MEASURED: Timed = Timed::phase("measured");
/// Each claim that held broken, asked, mended and asked again.
const BROKEN: Timed = Timed::phase("broken");
/// A disturbance, and every claim asked again after it.
const DISTURBED: Timed = Timed::phase("disturbed");
/// The rounds of the machines beside it that the machine under test pulls,
/// waited for as its pulls serve them.
const SERVED: Timed = Timed::phase("served");

/// How much of a file is read to tell a configuration from an image.
pub(crate) const LOOKED_AT: usize = 4096;

/// The atomos Network Manager in place of NetworkManager, in an image built
/// for a test (decision 0338): a parameter of the test world alone, until
/// the switch makes it every image's (roadmap M21.27).
///
/// Everything is compiled once and every image is built by the same code
/// (D-20261223-0852-2), so the preview is no cargo feature but this value,
/// which only `atomos test`'s arguments make ([`Preview::of`]): `atomos
/// build`, `atomos installer write`, `atomos install` and `atomos publish`
/// have no field it could come from, and nothing else can write one.
///
/// ```
/// use atomos_cli::command_line::arguments::{Cli, Command};
/// use atomos_cli::program::Preview;
/// use clap::Parser as _;
///
/// let asked = Cli::parse_from(["atomos", "test", "router.toml", "--network-manager-preview"]);
/// let Command::Test(arguments) = &asked.command else { unreachable!() };
/// assert!(Preview::of(arguments).is_some());
/// ```
///
/// Nothing outside the test world writes one:
///
/// ```compile_fail,E0451
/// use atomos_cli::program::Preview;
/// let _ = Preview { made: () };
/// ```
///
/// and no other command's arguments ask for one:
///
/// ```compile_fail,E0308
/// use atomos_cli::command_line::arguments::PublishArguments;
/// use atomos_cli::program::Preview;
/// fn asked(arguments: &PublishArguments) -> Option<Preview> {
///     Preview::of(arguments)
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Preview {
    /// Private, so that nothing but [`Preview::of`] makes one.
    made: (),
}

impl Preview {
    /// The preview, where `atomos test --network-manager-preview` asks for
    /// it.
    #[must_use]
    pub fn of(arguments: &crate::command_line::arguments::TestArguments) -> Option<Self> {
        arguments
            .network_manager_preview
            .then_some(Self { made: () })
    }
}

/// What the command line said, beyond the image.
#[derive(Clone, Copy)]
pub(crate) struct Asked<'a> {
    /// The image's memory, in mebibytes, where the command line says.
    pub(crate) memory: Option<NonZeroU64>,
    /// The atomos Network Manager's preview, only where
    /// `--network-manager-preview` asks (decision 0338); the daemon is
    /// laid from where atomos's programs are ([`Asked::building`]).
    pub(crate) preview: Option<Preview>,
    /// The record of the run every report is written from, where a report
    /// is asked for: one for every machine the command tests.
    pub(crate) recording: Option<&'a record::Recording>,
    /// The file the machine is described in and its project's, where it was
    /// built from them: where the record says its claims were declared.
    pub(crate) declared: Declared<'a>,
    /// For an image whose vault opens at boot, the vault it was built with,
    /// which the test opens a copy of (Q-170); and how its passphrase is had.
    pub(crate) vault: Option<crate::vault::BuiltWith<'a>>,
    /// The passphrase `vault` opens with, where the build that made it --
    /// a machine of a project's own vault -- knows it, rather than asking.
    pub(crate) opened: Option<&'a SecretBox<str>>,
    pub(crate) asking: &'a crate::vault::Asking,
    /// The proofs of the firewall's rulesets the command keeps, for every
    /// machine it builds (D-20261230-0330).
    pub(crate) proofs: &'a atomos_modulekit::proofs::Kept,
    /// Whether the image is booted once more, once every claim held, to break
    /// each and ask it again (Q-239): unless `--leave-out breaking` says not.
    pub(crate) breaking: bool,
    /// What is left out of what is done to the machine once every claim held
    /// (Q-187): nothing, unless told.
    pub(crate) left_out: &'a [LeftOut],
    /// The claims answered and not broken in the breaking run (measurement
    /// 0073): none, unless told.
    pub(crate) unbroken: &'a [Unbroken],
    /// The line the image's test daemon says at `warning` as it begins,
    /// handed it as `atomos.warned` (`--warn`): none, unless told.
    pub(crate) warn: Option<&'a str>,
    /// The devices' own files the prober stands on their networks as
    /// (Q-251).
    pub(crate) borrowed: &'a [Borrowed],
    /// Where the instance's root is kept, which the sites of the internal
    /// CA's are asked by: the keys directory named, or the one beside the
    /// configuration -- for a machine of a project, the project's, above the
    /// machine's own.
    pub(crate) root: Option<&'a Path>,
    /// The project's keys directory, its db certificate's one place, which
    /// the firmware of the machine under test enrols: a machine's project's
    /// own (`crate::reading::Place::shared_keys`); for an image, the one
    /// above the machine's keys directory `--keys` names, as a project lays
    /// them out -- `atomos.project.keys/` of `atomos.project.keys/<machine>/`
    /// ([`image_s_project_keys`]). None where no keys directory is named.
    pub(crate) project_keys: Option<&'a Path>,
    /// What a build here is given -- the prober's, and the image's for a
    /// configuration: the cache, where the prober and the runs' files are
    /// kept too, the init, and for a configuration's image the keyring, the
    /// program that keeps its domain, its keys and its settings. Where it is
    /// written is the test's to say.
    pub(crate) building: Where<'a>,
    /// The project's other machines, booted beside the one under test
    /// (docs/planning/the-project-test-world.md): none where it is tested
    /// alone.
    pub(crate) neighbours: &'a [Neighbour],
    /// How the prober finds the machine under test where another machine
    /// runs a network.
    pub(crate) found: Found<'a>,
    /// Where each file its tests place is read from, as the configuration
    /// its build read names it (roadmap M3.151): none for an image tested
    /// without it, whose tests' files are said not handed.
    pub(crate) sources: Option<&'a [atomos_config::inputs::TestSource]>,
    /// Whether the run is a coverage run (`--coverage`, decision 0277 §9).
    pub(crate) coverage: bool,
    /// In a coverage run, what it measures of the machine, as the
    /// configuration its build read says: none for an image tested as it
    /// is, which a coverage run refuses, and in any other run.
    pub(crate) measured: Option<&'a measuring::Measured>,
}

/// Where a machine tested was described: its own file and its project's.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Declared<'a> {
    /// The machine's own file.
    pub(crate) file: Option<&'a Path>,
    /// Its project's file.
    pub(crate) project: Option<&'a Path>,
}

impl<'a> Declared<'a> {
    /// Where the machine at `place` is described: nowhere for an image,
    /// whose claims name the configuration it was built from.
    pub(crate) fn at(place: &'a crate::reading::Place) -> Self {
        match place {
            crate::reading::Place::File(_) => Self::default(),
            crate::reading::Place::Machine { project, file, .. } => Self {
                file: Some(file),
                project: Some(project.file()),
            },
        }
    }

    /// The record's subject: the machine described here, the image at
    /// `path` called `display` -- `named` where it is a machine of a
    /// project, else by its image's name -- its run in `run`.
    pub(crate) fn subject(
        self,
        named: Option<&str>,
        (path, display): (&Path, &str),
        run: &Path,
    ) -> record::Subject {
        let alone = image_named(path, display);
        record::Subject::new(
            named.unwrap_or(&alone),
            (self.file.unwrap_or(path), self.file, self.project),
            run,
        )
    }
}

/// The record a command's reports are written from, where `reports` asks
/// for any: begun now, the event stream's file made at once. A report of
/// the code that ran is only a coverage run's (`coverage`).
///
/// # Errors
///
/// A report of the code that ran asked of a run that measures none; an
/// event stream's file that cannot be made.
pub(crate) fn recording(
    reports: &[Report],
    coverage: bool,
) -> Result<Option<record::Recording>, Error> {
    if let Some(report) = reports
        .iter()
        .find(|report| report.format.of_code() && !coverage)
    {
        bail!(
            "--report {}={} reports the code a coverage run measured: only `atomos test \
             --coverage` writes it",
            report.format.word(),
            report.file.display()
        );
    }
    // The findings are the command's, written from what it said, never
    // from the record of the run.
    let recorded: Vec<Report> = reports
        .iter()
        .filter(|report| !report.format.of_findings())
        .cloned()
        .collect();
    if recorded.is_empty() {
        return Ok(None);
    }
    record::Recording::new(&recorded, std::time::SystemTime::now()).map(Some)
}

/// The test's `tested` of the machines at `places`, and then the run's
/// record closed: the reports written a last time and the event stream
/// ended, whether the test passed or not -- the test's failure said first,
/// where there is one. A run that failed before anything of it was recorded
/// -- a build that did not go through, claims that could not be read --
/// leaves no report that reads as passed: what stopped it is a fault of
/// each machine asked for.
///
/// # Errors
///
/// The test's own, and a report that cannot be written.
pub(crate) fn recorded(
    recording: Option<&record::Recording>,
    (tested, places): (Result<(), Error>, &[crate::reading::Place]),
) -> Result<(), Error> {
    let faulted = match (recording, &tested) {
        (Some(recording), Err(error)) if recording.untouched() => {
            let why = atomos_error::said(error.as_ref());
            places
                .iter()
                .try_for_each(|place| recording.fault(&named(place), &why))
        }
        _ => Ok(()),
    };
    let finished = recording.map_or(Ok(()), record::Recording::finished);
    tested.and(faulted).and(finished)
}

/// The name a run's record gives the machine at `place`: a project's
/// machine its entry's, an image its file's.
pub(crate) fn named(place: &crate::reading::Place) -> String {
    match place {
        crate::reading::Place::Machine { name, .. } => name.clone(),
        crate::reading::Place::File(path) => image_named(path, &path.display().to_string()),
    }
}

/// The name a run's record gives an image tested alone, at `path`, called
/// `display`: its file's, without its extension -- the same however its
/// file was named on the command line.
pub(super) fn image_named(path: &Path, display: &str) -> String {
    path.file_stem().map_or_else(
        || display.to_owned(),
        |stem| stem.to_string_lossy().into_owned(),
    )
}

/// How the prober finds the machine under test on a network another machine
/// of its project runs.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Found<'a> {
    /// The name it is answered by there: its own, where none is said.
    pub(crate) named: Option<&'a str>,
    /// Whether it is a class's device, whose name it makes itself at boot
    /// (Q-273): found by its card there instead.
    pub(crate) class: bool,
}

/// Another machine of the project, booted beside the one under test: as it
/// was built, and what its vault opens with, where it opens one at boot.
pub(crate) struct Neighbour {
    /// Its name, which is its host name.
    name: String,
    /// What its image carries.
    carried: Carried,
    /// The file its build placed, which it is booted from.
    path: PathBuf,
    /// Its vault as its build wrote it, and its own passphrase, which its
    /// build had.
    vault: Option<VaultCopy>,
    /// Whether it is another device of the class under test, which that one
    /// is to be told apart from.
    another: bool,
    /// The files its tests place, read as its configuration names them
    /// (roadmap M3.151).
    fixtures: Vec<fixtures::Laid>,
    /// The firmware that trusts its db key, and the run's own key.
    enrolled: enrolling::Enrolled,
}

/// The prober's configuration, compiled into this program: the machine at
/// the other end of every wire is the same wherever it is built.
const PROBER: &str = include_str!("../../data/prober.atomos.yaml");

/// The prober's memory ([`atomos_test_world::PROBER_MEMORY`]).
const PROBER_MEMORY: NonZeroU64 = atomos_test_world::PROBER_MEMORY;

/// The prober's processors.
const PROBER_PROCESSORS: std::num::NonZeroU32 = std::num::NonZeroU32::MIN;

/// How long the prober has to stand on its wires once started, the image to
/// answer its own claims once started -- and besides, the longest one claim
/// of its is given ([`Carried::answering`]) -- and the prober to ask the rest
/// once the image is up: each several times what a boot on a busy machine
/// takes.
const STANDING: Duration = Duration::from_mins(5);
const ANSWERING: Duration = atomos_config::expectations::ANSWERED_WITHIN;
const PROBING: Duration = Duration::from_mins(15);

/// How long the image has to break every claim that held, ask it, mend it
/// and ask it again (Q-239): a few seconds each, and half a minute for one
/// whose service takes that to come back.
const BREAKING: Duration = Duration::from_mins(30);

/// What an image carries that a test asks with.
struct Carried {
    image: read::Image,
    /// The record of what its copies were copied from, read from the
    /// project where the test was handed it (roadmap M3.227): none for an
    /// image tested on its own, or one that copies nothing.
    sources: Option<String>,
    /// The system for its slot, where the image is a UKI whose command line
    /// names one: the files the build wrote beside it (decision 0061). A
    /// disk carries its own.
    system: Option<atomos_image::disk::OwnedSystem>,
    /// The other members of its cluster, by name (decision 0148): one booted
    /// beside it is taken away a while.
    cluster: Vec<String>,
    /// The other ends of its links between sites, by name (Q-274): the
    /// prober stands on each network one booted beside it runs, as a client
    /// there (realuse-r12-1).
    linked: Vec<String>,
    /// The memory it boots and runs in: by its UKI ([`plan::memory`]), or
    /// the floor its machine is held to, or what its build recorded it needs
    /// at the least, where that is more.
    memory: NonZeroU64,
    /// The least bytes of the `NVMe` disk the floor its machine is held to
    /// asks for (Q-513), `0` where it asks for none: a blank disk of exactly
    /// that, which every machine booted from it is given ([`Self::floored`]).
    nvme: u64,
    /// The processors it runs on: what its build recorded it needs at the
    /// least, one where it recorded nothing.
    processors: std::num::NonZeroU32,
    /// Its claims, read from its claims file once: an image with a line
    /// there that is no claim is refused before anything boots.
    claims: Vec<Claim>,
    networks: String,
    world: String,
    /// Whether it is a test image already, which is booted as it is.
    fitted: bool,
    /// Whether its line names a serial console of its own, a virtual
    /// machine's, which the harness reads it on
    /// ([`atomos_test_image::fitting::read_on_its_serial_console`]).
    serial_console: bool,
    /// How its vault is opened at boot, where it opens one: what the test
    /// hands it in place of its hypervisor or a person at its console.
    vault: Option<Unlock>,
    /// The providers it dials, which the test stands in front of their
    /// networks (Q-157).
    providers: Vec<Provider>,
    /// The time servers it keeps its clock from, which the world's clock is
    /// certified for (Q-150).
    clocks: Vec<String>,
    /// The hosts of the pages the project's tests ask it for, which the
    /// world serves with a certificate for each as well (M1.7).
    pages: Vec<String>,
    /// The members of the pools of a machine that is not virtual, each of
    /// which the test stands a marked disk in for (Q-370): their GUIDs drawn
    /// once a test.
    members: Vec<stand_in::Member>,
    /// The pools of a virtual machine, each a partition of the disk the
    /// test lays around its UKI as the installer lays it (decision 0141):
    /// their GUIDs drawn once a test.
    partitions: Vec<atomos_image::disk::Data>,
    /// The provider it keeps its domain with, which the prober stands for
    /// (Q-135).
    keeper: Option<atomos_config::expectations::wire::Keeper>,
    /// The networks of its own `WireGuard` makes, which the prober stands on
    /// as a device (Q-159, Q-251).
    tunnels: Vec<atomos_config::expectations::wire::Tunnel>,
    /// The names the operator's tests ask its resolver for, which the
    /// world's zone has: at the address a test names, where one does
    /// (Q-186).
    names: Vec<(String, Option<std::net::Ipv4Addr>)>,
    /// The WLANs it joins, whose access points the test stands for inside
    /// the machine, each bridged to a wire of its own.
    radios: Vec<plan::Aerial>,
    /// The DNS threat feeds it fetches, which the world serves at their
    /// hosts (decision 0089).
    feeds: Vec<atomos_config::expectations::wire::Fed>,
    /// The backup hub that pulls it (Q-454), a machine of its project booted
    /// beside it, which the test has pull it ([`booting`]).
    hub: Option<atomos_config::expectations::wire::Pulling>,
    wires: Vec<plan::Wire>,
}

impl Carried {
    /// How long the machine is waited for to answer all it claims:
    /// [`ANSWERING`] for the round, and besides the longest the test daemon
    /// gives any one of its claims, read from the claim's argument vector as
    /// the daemon reads it ([`atomos_test_world::patience::patience_of`]):
    /// a claim that runs to its own end still answers, with its own words,
    /// before the harness stops listening -- the last of the order an
    /// attack's bounds are derived in (`atomos_config`'s exhaustion claims;
    /// QA's effect of 2026-12-26 on build17: `exhaustion:fork_bomb` given
    /// 612 s by the daemon, its summary waited for 600 s from boot).
    fn answering(&self) -> std::time::Duration {
        ANSWERING
            + self
                .claims
                .iter()
                .map(|claim| {
                    let words = atomos_test_world::claim::fields(&claim.check);
                    atomos_test_world::patience::patience_of(
                        &words.iter().map(String::as_str).collect::<Vec<_>>(),
                    )
                })
                .max()
                .unwrap_or(atomos_test_world::patience::PATIENCE)
    }

    /// The disk this machine starts from, with `uki` -- the image made from
    /// it for a test -- in place of the UKI it ships, and the list of its
    /// pools' members (Q-370): those it lists of its own disk, and the disks
    /// the test stands in for the rest, as the installer lists them. An
    /// image that is a UKI is written around, its system in slot A, which it
    /// boots from as it does on a machine, and a virtual machine's pools
    /// partitions beside it, as the installer lays its disk
    /// ([`building::around`], decisions 0061 and 0141). An image that is a
    /// disk, at `image`, is started from itself, beneath an overlay that
    /// holds its ESP again ([`building::over`]): one disk, its own, as the
    /// machine has once installed. With the logical sector it is laid out
    /// in, which QEMU presents it in: a test's own for a disk written
    /// around, the image's own for a disk image (decision 0133).
    fn disk(
        &self,
        run: &Path,
        machine: &str,
        (image, uki): (&Path, &[u8]),
    ) -> Result<(PathBuf, atomos_image::sector::Size), Error> {
        let mut members = self.image.members.clone().unwrap_or_default();
        members.extend(stand_in::listed(&self.members).into_bytes());
        members.extend(
            atomos_installer::layout::listed(
                &self.partitions,
                atomos_image::disk::Transport::Internal,
            )
            .into_bytes(),
        );
        match &self.system {
            Some(system) => Ok((
                building::around(
                    run,
                    machine,
                    uki,
                    (&members, system.in_its_slot()),
                    &self.partitions,
                )?,
                building::SECTOR,
            )),
            None => Ok((
                building::over(run, machine, image, (uki, &members))?,
                building::laid_in(image)?,
            )),
        }
    }

    /// The disks the test stands in for its pools' members
    /// ([`stand_in::made`]), in `run` and named
    /// after `machine`, the one it is started as -- `display` in what is said
    /// where one cannot be made. The image under test and every neighbour
    /// beside it are given them alike: the list on the disk it starts from
    /// ([`Self::disk`]) names each member, and its pools wait for them at
    /// boot (PF-1).
    fn stood_in(&self, run: &Path, machine: &str, display: &str) -> Result<Vec<PathBuf>, Error> {
        stand_in::made(run, machine, &self.members)
            .with_context(|| format!("{display}: the disks of its pools"))
    }

    /// The disks the machine `machine` is started with beside its own, made
    /// in `run`: the stand-ins of its pools ([`Self::stood_in`])
    /// and the `NVMe` disk its floor asks for ([`Self::floored`]).
    fn disks(&self, run: &Path, machine: &str, display: &str) -> Result<qemu::Beside, Error> {
        Ok(qemu::Beside {
            stood_in: self.stood_in(run, machine, display)?,
            nvme: self.floored(run, machine, display)?,
        })
    }

    /// The blank `NVMe` disk the floor of this machine asks for, where it
    /// asks for one (Q-513): a sparse file of exactly the bytes it asks for
    /// in `run`, named after `machine`, the one it is started as, as its
    /// other disks are -- `display` in what is said where it cannot be made
    /// -- so that it boots on what its running version holds it to
    /// (`updates:hardware`). Never one stood in for a pool: it holds
    /// nothing, and is found by nothing the machine mounts.
    fn floored(&self, run: &Path, machine: &str, display: &str) -> Result<Option<PathBuf>, Error> {
        if self.nvme == 0 {
            return Ok(None);
        }
        let disk = run.join(format!("{machine}.nvme.raw"));
        std::fs::File::create(&disk)
            .and_then(|file| file.set_len(self.nvme))
            .with_context(|| {
                format!(
                    "{display}: making {}, the NVMe disk its floor asks for",
                    disk.display()
                )
            })?;
        Ok(Some(disk))
    }

    /// The boot loader the image is started by, which the firmware has to
    /// trust: the one its build wrote beside a UKI, or the one a disk's ESP
    /// starts its version by; nothing for an image the firmware starts
    /// itself.
    fn loader(&self) -> Option<&[u8]> {
        self.system.as_ref().map_or_else(
            || {
                self.image
                    .started
                    .as_ref()
                    .map(|started| started.loader.as_slice())
            },
            |system| Some(system.loader.as_slice()),
        )
    }

    /// Its host name, as it claims to have written it -- where it has one
    /// of its own: a class's device makes its own at boot (Q-273).
    fn host_name(&self) -> Option<String> {
        self.claims.iter().find_map(|claim| match &claim.check {
            atomos_test_world::claim::Check::FileEquals { path, content }
                if claim.id == "system:hostname/file" && path == "/etc/hostname" =>
            {
                Some(content.clone())
            }
            _ => None,
        })
    }

    /// The daemon `program` a test image of the machine is made with, the
    /// files its tests place, `fixtures`, the record of what its copies
    /// were copied from (roadmap M3.227), and the services a coverage run
    /// measures, `measured`.
    fn daemon<'a>(
        &'a self,
        program: &'a [u8],
        fixtures: &'a [fixtures::Laid],
        measured: &'a [String],
    ) -> fixtures::Daemon<'a> {
        fixtures::Daemon::of(program, fixtures)
            .copied_from(self.sources.as_deref())
            .measuring(measured)
    }
}

/// The copy of an image's vault a test opens in place of it (Q-170) -- or,
/// of an image fitted for a test already, the vault it carries itself --
/// and what the machine is handed to open it -- and the operator's, open,
/// for a provider's password.
struct Shadow {
    copy: VaultCopy,
    way: Unlock,
    vault: atomos_vault::Vault,
}

/// A machine's vault as its build wrote it, and the passphrase it opens
/// with: what the machine is handed, as its way to open it asks
/// ([`handing::vault_handed`]).
struct VaultCopy {
    written: String,
    passphrase: SecretBox<str>,
}

impl VaultCopy {
    /// The vault `written`, which opens with `passphrase`.
    fn new(written: String, passphrase: SecretBox<str>) -> Self {
        Self {
            written,
            passphrase,
        }
    }
}

/// Test the image at `path`.
///
/// # Errors
///
/// What this machine lacks to start one, an image that cannot be read or
/// wired, a machine that does not start or answer -- and, once everything
/// was asked, a claim that does not hold.
pub(crate) fn test(machine: Assigned<'_>, asked: &Asked<'_>, output: &Output) -> Result<(), Error> {
    let place = machine.place();
    // A file is an image built already, as the place was read by what the
    // file begins with ([`crate::reading::located`]); a coverage run of one
    // is refused before anything is asked of this machine.
    if let (crate::reading::Place::File(image), true) = (place, asked.coverage) {
        bail!(measuring::unmeasurable(&image.display().to_string()));
    }
    let missing = needed::missing();
    if !missing.is_empty() {
        bail!(
            "this machine cannot start the machines a test needs:\n  {}",
            missing.join("\n  ")
        );
    }
    let crate::reading::Place::File(path) = place else {
        return built_then_tested(machine, asked, output);
    };
    built_already(path, asked)?;
    let carried = carried(path)?;
    let run = workspace(&cache_root(asked.building.cache)?, path)?;
    let display = path.display().to_string();
    let test = || tested((path, &display), &carried, &run, asked, output);
    alone((&display, &carried, &[]), asked, output, test)
}

/// The test of the image that carries `carried`, called `name`, with
/// `neighbours` booted beside it, by `test`, on what this machine has free
/// now ([`alone_in`], [`concurrency::Room::here`]).
///
/// # Errors
///
/// As [`alone_in`].
fn alone(
    machines: (&str, &Carried, &[Neighbour]),
    asked: &Asked<'_>,
    output: &Output,
    test: impl Fn() -> Result<(), Error> + Sync,
) -> Result<(), Error> {
    alone_in(machines, (asked, concurrency::Room::here), output, test)
}

/// The test of the image that carries `carried`, called `name`, with
/// `neighbours` booted beside it, by `test`: what it needs of what `room`
/// says the host has free said first, or why it is refused, as a project's
/// tests are ([`concurrency::tested`]).
///
/// # Errors
///
/// A line of its networks file, or of a neighbour's, that is no network
/// ([`needed`]); what kept this machine's free memory from being read; its
/// refusal; and what `test` failed with.
fn alone_in(
    (name, carried, neighbours): (&str, &Carried, &[Neighbour]),
    (asked, room): (
        &Asked<'_>,
        impl FnOnce() -> Result<concurrency::Room, Error>,
    ),
    output: &Output,
    test: impl Fn() -> Result<(), Error> + Sync,
) -> Result<(), Error> {
    let need = needed(carried, neighbours, asked)?;
    concurrency::tested(&[(name, (), need)], (None, room), output, |()| test())
}

/// Refused where `file` is one a build wrote beside its UKI and that UKI is
/// there -- its system, its verity partition, its boot loader, its record,
/// its bill of materials, the container images it packed, the settings it
/// derived: none is an image a test boots, and the refusal names the UKI
/// by the build's own naming of its files ([`crate::placing::Named`]) and
/// says what the file given is (the largest of them, `laptop.root.raw`, was
/// taken for the image: realuse-r17-4). Any other file is read as it is:
/// an installed disk, a configuration, and a file of a build whose UKI is
/// not beside it.
///
/// # Errors
///
/// `file` named as a file of a build whose UKI is beside it.
pub(crate) fn beside_its_uki(file: &Path) -> Result<(), Error> {
    let Some((named, which)) = crate::placing::Named::beside_its_uki(file) else {
        return Ok(());
    };
    let uki = named.uki();
    if !uki.is_file() {
        return Ok(());
    }
    bail!(
        "test {}, {}; {} is {}",
        uki.display(),
        crate::placing::File::Uki.what(),
        file.display(),
        which.what()
    );
}

/// The project's keys directory of an image whose machine's keys directory
/// is `keys`: the one it lies in, as a project lays them out -- its db key
/// in `atomos.project.keys/`, above every machine's own,
/// `atomos.project.keys/<machine>/` (Q-405). An image does not say which
/// project it came from; its keys directory does. The directory above is
/// read from the path as named, without the file system: a name's parent,
/// the working directory for a name alone, and `..` after a path that ends
/// in `.` or `..` -- `--keys .` from within a machine's directory names the
/// project's keys `./..`. None where none is named, or the root.
pub(crate) fn image_s_project_keys(keys: Option<&PathBuf>) -> Option<PathBuf> {
    let keys = keys?;
    match keys.components().next_back()? {
        std::path::Component::Normal(_) => keys.parent().map(|above| {
            if above.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                above.to_path_buf()
            }
        }),
        std::path::Component::CurDir | std::path::Component::ParentDir => Some(keys.join("..")),
        std::path::Component::RootDir | std::path::Component::Prefix(_) => None,
    }
}

/// An image at `path`, tested as `asked`: refused where the test asks for
/// what only a build gives -- the atomos Network Manager's preview, which
/// is how a test builds an image (decision 0338), not how it boots one built
/// already. Refused rather than ignored.
fn built_already(path: &Path, asked: &Asked<'_>) -> Result<(), Error> {
    if asked.preview.is_some() {
        bail!(
            "--network-manager-preview builds the image a test boots; {} is an image, built \
             already with what it carries",
            path.display()
        );
    }
    Ok(())
}

/// Whether a file that starts with `start` is a configuration rather than an
/// image: text, which no image is -- each format has a zero in its first
/// bytes, a UKI's header and a disk's empty boot sector alike. What it is,
/// never what its name ends in.
pub(crate) fn a_configuration(start: &[u8]) -> bool {
    let text = match std::str::from_utf8(start) {
        Ok(text) => text,
        // A character cut where the reading stopped is still text.
        Err(error) if error.error_len().is_none() => {
            std::str::from_utf8(&start[..error.valid_up_to()]).unwrap_or_default()
        }
        Err(_) => return false,
    };
    !text.is_empty() && !text.contains('\0')
}

/// One machine built for its test: where its build is kept, what the build
/// made and the image carries, and what its test is handed of the build's
/// -- the vault beside it, its keys, the instance's root.
struct Built {
    /// Where it is described: its file, what its test is called, and its
    /// project's.
    place: crate::reading::Place,
    run: PathBuf,
    made: crate::build::Made,
    vault: PathBuf,
    keys: PathBuf,
    root: PathBuf,
    /// The project's keys, where its db certificate is.
    project_keys: PathBuf,
}

/// Of what `atomos test` was asked, what its builds read: the vault named,
/// where the builds read from and write to, the asker of the project's
/// passphrase, the command's store of the firewall's proofs, and the
/// network manager's preview where one is asked (decision 0338) -- nothing
/// a test records into, so that its machines are
/// built at once, each on a thread of its own.
#[derive(Clone, Copy)]
struct Building<'a> {
    vault: Option<crate::vault::BuiltWith<'a>>,
    places: Where<'a>,
    asking: &'a crate::vault::Asking,
    preview: Option<Preview>,
    proofs: &'a atomos_modulekit::proofs::Kept,
}

impl<'a> Building<'a> {
    fn of(asked: &Asked<'a>) -> Self {
        Self {
            vault: asked.vault,
            places: asked.building,
            asking: asked.asking,
            preview: asked.preview,
            proofs: asked.proofs,
        }
    }
}

/// `atomos test <configuration>`'s build (Q-185): the image `machine`
/// describes built as `atomos build` builds it -- bound by its own settings
/// file, its keys beside it, its route and summary -- into a directory of
/// its own in the cache rather than beside it; beside the project's other
/// machines, on a thread of its own with its `seat` in their run.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos test builds each machine it boots with the build's grant (R139-7)"
)]
fn built_for_a_test(
    machine: Assigned<'_>,
    (asked, command): (Building<'_>, &crate::cache::Commanding),
    (output, seat): (&Output, Option<&atomos_engine::actions::Seat<'_>>),
) -> Result<Built, Error> {
    let place = machine.place();
    let path = place.home();
    // Refused rather than ignored: the vault a configuration's image carries
    // is the one beside it, which its build reads.
    if asked.vault.is_some() {
        bail!(
            "--vault names the vault of an image; {} is a configuration, whose vault is the one \
             beside it, {}",
            path.display(),
            crate::vault::beside(path).display()
        );
    }
    let vault = crate::vault::beside(path);
    let keys = asked.places.keys.cloned().unwrap_or_else(|| place.keys());
    let root = place.root_in(asked.places.keys);
    let run = workspace(command.root(), place.file())?;
    let named = run.join("image");
    let made = crate::build::build(
        machine,
        (
            &Where {
                output: Some(&named),
                keys: Some(&keys),
                ..asked.places
            },
            command,
        ),
        Inputs::now(crate::build::granted(crate::build::Building::Test)),
        Wanted::ATest(asked.preview),
        (output, asked.asking, asked.proofs),
        (Afterwards::Told, seat),
    )?;
    Ok(Built {
        place: place.clone(),
        run,
        made,
        vault,
        keys,
        root,
        project_keys: place.shared_keys(),
    })
}

impl Built {
    /// Its test, in `run`, with `neighbours` booted beside it and `named` the
    /// name it is found by: the build's vault -- a machine of a project's own,
    /// opened by the passphrase the build had -- its keys and its root.
    fn tested(
        &self,
        run: &Path,
        (neighbours, named): (&[Neighbour], Option<&str>),
        asked: &Asked<'_>,
        output: &Output,
    ) -> Result<(), Error> {
        let (vault, opened) =
            crate::vault::BuiltWith::after_a_build(self.made.vault.as_ref(), &self.vault);
        let asked = &Asked {
            vault: Some(vault),
            opened,
            root: Some(&self.root),
            project_keys: Some(&self.project_keys),
            building: Where {
                keys: Some(&self.keys),
                ..asked.building
            },
            neighbours,
            found: Found {
                named,
                class: self.made.class.is_some(),
            },
            sources: Some(&self.made.sources),
            declared: Declared::at(&self.place),
            measured: asked.coverage.then_some(&self.made.measured),
            ..*asked
        };
        let uki = &self.made.uki;
        // With the content of the requests its tests send, read from its
        // configuration's files and handed to the prober, never the image
        // (Q-146, roadmap M3.150).
        let tested =
            requests::carried(uki, (self.place.file(), self.place.home())).and_then(|carried| {
                tested(
                    (uki, &self.place.file().display().to_string()),
                    &carried,
                    run,
                    asked,
                    output,
                )
            });
        crate::reading::warned(output, &self.made.warnings);
        tested
    }

    /// `neighbours`, and for a class's image another device of it, booted
    /// before the one under test -- a class as a sample of two (round 15):
    /// the second shows whether two devices of one class get in each other's
    /// way, the same address or the same name.
    ///
    /// Only where a machine of the project runs every network the device is
    /// on: the prober hands the one address it has to whoever asks, and two
    /// devices on a network of its would be handed the same.
    fn sampled(
        &self,
        mut neighbours: Vec<Neighbour>,
        output: &Output,
    ) -> Result<Vec<Neighbour>, Error> {
        let Some(class) = &self.made.class else {
            return Ok(neighbours);
        };
        let own = carried(&self.made.uki)?;
        let theirs = run_beside(&neighbours)?;
        let unrun: Vec<&str> = atomos_config::expectations::wire::Network::all(&own.networks)
            .map_err(|why| anyhow!("{}: its networks, {why}", self.made.uki.display()))?
            .into_iter()
            .map(|network| network.name)
            .filter(|network| !theirs.contains_key(network))
            .collect();
        if unrun.is_empty() {
            let mut another = self.beside(&format!("{class}-another"))?;
            another.another = true;
            neighbours.push(another);
        } else {
            output.note(&format!(
                "{}: one device of the class is booted, not two: no machine of the project runs \
                 {}, where the test hands the one address it has to whoever asks",
                self.place.file().display(),
                unrun.join(", ")
            ));
        }
        Ok(neighbours)
    }

    /// It, as another machine of its project boots it beside one under
    /// test, enrolled under the keys of the signer of the run it starts
    /// ([`enrolling::the_run_s_signer`]).
    fn beside(&self, name: &str) -> Result<Neighbour, Error> {
        self.beside_by(name, enrolling::the_run_s_signer()?)
    }

    /// [`Self::beside`], the run's keys it is enrolled under held by
    /// `signing`.
    fn beside_by(
        &self,
        name: &str,
        signing: atomos_engine::signing::Signing,
    ) -> Result<Neighbour, Error> {
        let uki = &self.made.uki;
        let carried = carried(uki)?;
        let file = self.place.file().display().to_string();
        Ok(Neighbour {
            name: name.to_owned(),
            fixtures: fixtures::beside(&carried.world, &self.made.sources)?,
            carried,
            path: uki.clone(),
            vault: handing::copy_of(self.made.vault.as_ref()),
            another: false,
            enrolled: enrolling::enrolled(Some(&self.project_keys), &file, signing)?,
        })
    }
}

/// `atomos test <configuration>` (Q-185): the image it describes built as
/// `atomos build` builds it, then tested in the directory it was built in --
/// removed with the run's other files once the test passed; kept with them,
/// for a second look, when it did not.
fn built_then_tested(
    machine: Assigned<'_>,
    asked: &Asked<'_>,
    output: &Output,
) -> Result<(), Error> {
    let places = std::slice::from_ref(machine.place());
    let held = (places, asked.building.cache_size);
    crate::cache::Commanding::holding(asked.building.cache, held, Some(output), |command| {
        let built = built_for_a_test(machine, (Building::of(asked), command), (output, None))?;
        let neighbours = built.sampled(Vec::new(), output)?;
        let name = built.place.file().display().to_string();
        let carried = carried(&built.made.uki)?;
        let test = || built.tested(&built.run, (&neighbours, None), asked, output);
        alone((&name, &carried, &neighbours), asked, output, test)
    })
}

/// `atomos test <project>`: every machine of the project `assignment`
/// holds built once, each bound by its own settings file, then each tested
/// with the others booted beside it on the segments they share
/// (docs/planning/the-project-test-world.md) -- the builds kept until the
/// last test is done, as each is booted again beside the next -- as many
/// tests at once as the host carries and `parallel` allows, at most
/// ([`concurrency`]). With `under_test`, that machine alone is tested, the
/// others built to be booted beside it.
///
/// # Errors
///
/// As [`test()`], for any of them -- each tested whether another failed or
/// not, and the first failure, in the project's order, said.
pub(crate) fn project(
    assignment: &Assignment<'_>,
    (under_test, parallel): (Option<&str>, Option<NonZeroUsize>),
    asked: &Asked<'_>,
    output: &Output,
) -> Result<(), Error> {
    let missing = needed::missing();
    if !missing.is_empty() {
        bail!(
            "this machine cannot start the machines a test needs:\n  {}",
            missing.join("\n  ")
        );
    }
    // One hold on the cache for every machine of the project, and one
    // collection once the test ends, whether it passed or not.
    let held = (assignment.places(), asked.building.cache_size);
    crate::cache::Commanding::holding(asked.building.cache, held, Some(output), |command| {
        built_and_tested(assignment, (under_test, parallel), (asked, command), output)
    })
}

/// [`project`]'s machines built, in the cache `command` holds, then tested.
fn built_and_tested(
    assignment: &Assignment<'_>,
    (under_test, parallel): (Option<&str>, Option<NonZeroUsize>),
    (asked, command): (&Asked<'_>, &crate::cache::Commanding),
    output: &Output,
) -> Result<(), Error> {
    let mut names = Vec::with_capacity(assignment.places().len());
    let mut machines = Vec::with_capacity(assignment.places().len());
    for machine in assignment.each() {
        let crate::reading::Place::Machine { name, .. } = machine.place() else {
            bail!(
                "{} is no machine of a project",
                machine.place().file().display()
            );
        };
        names.push(name.as_str());
        machines.push(machine);
    }
    said_in_the_field(
        machines.iter().map(|machine| machine.place()),
        asked.building.keys,
        output,
    );
    // Every machine built first, at once, each by its own settings.
    let building = Building::of(asked);
    let built = paired(
        names,
        crate::together::at_once(
            &machines,
            &|machine, seat| built_for_a_test(machine, (building, command), (output, Some(seat))),
            output,
        ),
    )?;
    // Each test with the machines it boots beside the one it tests, and
    // what it needs of the host at once.
    let mut tests = Vec::with_capacity(built.len());
    for (index, (name, machine)) in built.iter().enumerate() {
        if under_test.is_some_and(|only| only != *name) {
            continue;
        }
        let neighbours = built
            .iter()
            .enumerate()
            .filter(|(other, _)| *other != index)
            .map(|(_, (name, other))| other.beside(name))
            .collect::<Result<Vec<_>, Error>>()?;
        let neighbours = machine.sampled(neighbours, output)?;
        let need = needed(&carried(&machine.made.uki)?, &neighbours, asked)?;
        tests.push((*name, (*name, machine, neighbours), need));
    }
    let room = (parallel, concurrency::Room::here);
    concurrency::tested(&tests, room, output, |(name, machine, neighbours)| {
        let run = workspace(command.root(), machine.place.file())?;
        machine.tested(&run, (&neighbours[..], Some(*name)), asked, output)
    })?;
    for (_, done) in &built {
        building::passed(&done.run)?;
    }
    Ok(())
}

/// What a test of its project says of a machine before anything is built
/// ([`in_the_field`]).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Fielded {
    /// The version it runs in the field and where its finished build is
    /// kept, or why none is asked: how far its publications came.
    Note(String),
    /// The version it runs is not kept whole here: a finding about its store
    /// of versions.
    Finding(Warning),
}

/// What a test of its project says of the machine `place` describes before
/// anything is built: the version it runs in the field and the finished
/// build of it kept -- the version an update of it would start from
/// (roadmap M16.3) -- or why none is asked, or, as a finding, that the
/// version it runs is not kept whole here; nothing where nothing was
/// published to it from here. Its keys are `keys` where named, its own
/// otherwise.
fn in_the_field(place: &crate::reading::Place, keys: Option<&PathBuf>) -> Option<Fielded> {
    use crate::publish::field::{self, Field, Unasked};
    let crate::reading::Place::Machine { project, name, .. } = place else {
        return None;
    };
    let keys = keys.cloned().unwrap_or_else(|| place.keys());
    let not_kept = |why: String| {
        Some(Fielded::Finding(Warning::new(
            &warnings::FIELD_VERSION_NOT_KEPT,
            format!("{name}: {why}"),
        )))
    };
    match field::of(&project.project().name.value, name, &keys) {
        Ok(Field::Kept(former)) => Some(Fielded::Note(format!("{name} {former}"))),
        Ok(Field::NotAsked(Unasked::Unpublished)) => None,
        Ok(Field::NotAsked(why)) if why.is_finding() => not_kept(why.to_string()),
        Ok(Field::NotAsked(why)) => Some(Fielded::Note(format!(
            "{name}: no version of it in the field is asked: {why}"
        ))),
        Err(error) => not_kept(format!(
            "its store of versions does not hold together: {}",
            atomos_error::said(error.as_ref())
        )),
    }
}

/// What a test of a project says of each of its machines at `places`
/// before anything is built ([`in_the_field`]): a note, or a finding by its
/// entry; nothing of a machine nothing was published to. Their keys are
/// `keys` where named, each its own otherwise.
fn said_in_the_field<'a>(
    places: impl Iterator<Item = &'a crate::reading::Place>,
    keys: Option<&PathBuf>,
    output: &Output,
) {
    for place in places {
        match in_the_field(place, keys) {
            Some(Fielded::Note(said)) => output.note(&said),
            Some(Fielded::Finding(finding)) => crate::reading::warn(output, &finding),
            None => {}
        }
    }
}

/// A machine of a project as a test world starts it at the version it runs
/// in the field (roadmap M16.3, item 1): that version, kept whole, the
/// machine's keys and its instance's root, where its keys keep them, and
/// its project's keys, whose db certificate is enrolled -- the project's
/// own, as a machine built for its test has them, whichever machine's keys
/// are named ([`crate::reading::Place::shared_keys`]). Its own vault, where
/// the version carries one, is its project's vault's, in the machine's
/// compartment ([`crate::vault::machine_own`]), as a build hands its test
/// the vault it had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AtItsVersion {
    /// The version, its finished build kept.
    pub(crate) former: crate::publish::field::Former,
    /// The machine's keys: `--keys` where named, its own otherwise.
    pub(crate) keys: PathBuf,
    /// Where its instance's root is kept.
    pub(crate) root: PathBuf,
    /// Its project's keys, the Secure Boot db certificate among them.
    pub(crate) project_keys: PathBuf,
}

/// The machine at `place` at the version it runs in the field, its keys
/// `keys` where named, its own otherwise ([`crate::publish::field::of`]):
/// the one way a test world starts a machine at its former version.
///
/// # Errors
///
/// An image, which is its own version; a machine no version of which in the
/// field is asked, naming why; a store of versions that does not hold
/// together.
pub(crate) fn at_its_version(
    place: &crate::reading::Place,
    keys: Option<&PathBuf>,
) -> Result<AtItsVersion, Error> {
    use crate::publish::field::{self, Field};
    let crate::reading::Place::Machine { project, name, .. } = place else {
        bail!(
            "{} is an image, at its own version: a machine's configuration is what is started \
             at the version it runs in the field",
            place.file().display()
        );
    };
    let own = keys.cloned().unwrap_or_else(|| place.keys());
    match field::of(&project.project().name.value, name, &own)
        .with_context(|| format!("{name}: its store of versions does not hold together"))?
    {
        Field::Kept(former) => Ok(AtItsVersion {
            former,
            keys: own,
            root: place.root_in(keys),
            project_keys: place.shared_keys(),
        }),
        Field::NotAsked(why) => {
            bail!("{name}: no version of it in the field is asked, to start it at: {why}")
        }
    }
}

/// That `atomos test --field-version` of the machine at `place` was asked
/// neither with `--vault` nor `--coverage`, as `(vault, coverage)` say: its
/// vault is the one beside its configuration, and a coverage run measures a
/// machine it builds.
///
/// # Errors
///
/// Either named.
fn field_version_asked(
    place: &crate::reading::Place,
    (vault, coverage): (bool, bool),
) -> Result<(), Error> {
    if vault {
        bail!(
            "--vault names the vault of an image; {} is a configuration, whose vault is the one \
             beside it, {}",
            place.file().display(),
            crate::vault::beside(place.home()).display()
        );
    }
    if coverage {
        bail!(
            "--coverage measures a machine the test builds from its configuration, and \
             --field-version builds none: it starts {} at the finished build its store keeps",
            named(place)
        );
    }
    Ok(())
}

/// `atomos test --field-version`: the machine `machine` tested at the version
/// it runs in the field ([`at_its_version`]), alone, from the finished build
/// its store keeps -- nothing built -- under its keys, as an image built
/// already is tested, on firmware that trusts its own project's db key, as
/// a machine its configuration names is (`Built`): the project's keys
/// beside its project's file, never the directory above `--keys`, which
/// names a machine's keys and is an image's way to find its project's.
///
/// # Errors
///
/// As [`at_its_version`]; `--vault` or `--coverage` named, which a machine's
/// field version does not take; and as [`test()`].
pub(crate) fn at_its_field_version(
    machine: Assigned<'_>,
    asked: &Asked<'_>,
    output: &Output,
) -> Result<(), Error> {
    let place = machine.place();
    field_version_asked(place, (asked.vault.is_some(), asked.coverage))?;
    let at = at_its_version(place, asked.building.keys)?;
    let missing = needed::missing();
    if !missing.is_empty() {
        bail!(
            "this machine cannot start the machines a test needs:\n  {}",
            missing.join("\n  ")
        );
    }
    let uki = &at.former.uki;
    output.note(&format!(
        "{} {}: started at that version, nothing built",
        named(place),
        at.former
    ));
    let carried = carried(uki)?;
    // Its own vault, where the version carries one: as its project's vault
    // keeps it, with the passphrase it opens with, as its build had them;
    // the vault beside its configuration otherwise.
    let own = match (place, carried.vault.is_some()) {
        (crate::reading::Place::Machine { project, name, .. }, true) => Some(
            crate::vault::machine_own(project, asked.asking, name).with_context(|| {
                format!("{name}: its own vault, which {} carries", uki.display())
            })?,
        ),
        _ => None,
    };
    let beside = crate::vault::beside(place.home());
    let built_with = crate::vault::BuiltWith::after_a_build(own.as_ref(), &beside);
    let run = workspace(&cache_root(asked.building.cache)?, uki)?;
    tested(
        (uki, &place.file().display().to_string()),
        &carried,
        &run,
        &asked_at_its_field_version(asked, &at, place, built_with),
        output,
    )
}

/// What the test of the machine at `place` at its field version, `at`
/// ([`at_its_version`]), is asked, from what `asked` says: the vault it was
/// built with and the passphrase that opens it, `built_with`
/// ([`crate::vault::BuiltWith::after_a_build`]); its instance's root where
/// its configuration places it; its project's own keys, whose db
/// certificate its firmware enrols, never the directory above the keys
/// named; its keys; where it is described; and neither the tests' sources
/// nor a measurement, which a finished build does not hand.
fn asked_at_its_field_version<'a>(
    asked: &Asked<'a>,
    at: &'a AtItsVersion,
    place: &'a crate::reading::Place,
    (vault, opened): (crate::vault::BuiltWith<'a>, Option<&'a SecretBox<str>>),
) -> Asked<'a> {
    Asked {
        vault: Some(vault),
        opened,
        root: Some(&at.root),
        project_keys: Some(&at.project_keys),
        building: Where {
            keys: Some(&at.keys),
            ..asked.building
        },
        declared: Declared::at(place),
        sources: None,
        measured: None,
        ..*asked
    }
}

/// A machine a boot of the image starts: its name, the memory it is given,
/// its processors and the display its boot shows it on.
type Started<'a> = (
    &'a str,
    NonZeroU64,
    std::num::NonZeroU32,
    atomos_qemu::machine::Display,
);

/// Every machine a boot of the image starts: the project's other machines
/// beside it, the image -- named `image`'s name, in its memory with its
/// processors -- and, where `prober`, the prober; each on the display its
/// boot shows it on, the prober on none. The one list of them that the
/// plan counts ([`needed`]) and the boot reserves (`Boot::machines`,
/// `atomos_qemu::reservation::needed`), so that a test never reserves
/// more than it was planned at.
fn started<'a>(
    image: (&'a str, NonZeroU64, std::num::NonZeroU32),
    prober: bool,
    neighbours: &'a [Neighbour],
) -> Vec<Started<'a>> {
    let shown = atomos_qemu::machine::Display::OF_A_MACHINE;
    (neighbours.iter())
        .map(|neighbour| {
            (
                neighbour.name.as_str(),
                neighbour.carried.memory,
                neighbour.carried.processors,
                shown,
            )
        })
        .chain([(image.0, image.1, image.2, shown)])
        .chain(prober.then_some((
            "the prober",
            PROBER_MEMORY,
            PROBER_PROCESSORS,
            atomos_qemu::machine::Display::None,
        )))
        .collect()
}

/// What the test of the image that carries `carried` needs of the host
/// at once, with `neighbours` booted beside it, as `asked`: every machine
/// its boot starts ([`started`]) -- the image in its memory, every
/// neighbour in its own and the prober in its, where the image has wires
/// -- each at what its boot reserves it at; and its claims asked once,
/// twice again for each disturbance -- while degraded and once clear --
/// and once more where the breaking run asks them.
///
/// # Errors
///
/// A line of its networks file, or of a neighbour's, that is no network
/// ([`Carried::world_beside`]).
fn needed(
    carried: &Carried,
    neighbours: &[Neighbour],
    asked: &Asked<'_>,
) -> Result<concurrency::Need, Error> {
    let machines = started(
        (
            "the image",
            asked.memory.unwrap_or(carried.memory),
            carried.processors,
        ),
        !carried.wires.is_empty(),
        neighbours,
    );
    let disturbances =
        disturbing::Disturbance::chosen(asked.left_out, carried.world_beside(neighbours)?);
    let count = |count: usize| u64::try_from(count).unwrap_or(u64::MAX);
    let breaking = u64::from(asked.breaking && !carried.fitted);
    let rounds = 1 + 2 * count(disturbances.len()) + breaking;
    Ok(concurrency::Need::of(
        (machines.into_iter())
            .map(|(_, memory, processors, display)| (memory, processors.get(), display)),
        count(carried.claims.len()),
        rounds,
    ))
}

/// Each of `names` with what `made` made of its machine, in the project's
/// order -- every machine built first, at once -- or what `made` failed
/// with.
fn paired<T>(names: Vec<&str>, made: Result<Vec<T>, Error>) -> Result<Vec<(&str, T)>, Error> {
    Ok(names.into_iter().zip(made?).collect())
}

/// `atomos build --test`: the image a build just placed, tested, with every
/// file it placed there (Q-185) and the content of its requests read beside
/// `beside`, the configuration's file and its project's, as `atomos test`
/// reads them -- or, on a machine that cannot start the machines a test
/// needs, built and not tested, which is said.
///
/// # Errors
///
/// As [`test()`], but for what this machine lacks.
pub(crate) fn after_a_build(
    placed: &Path,
    beside: (&Path, &Path),
    asked: &Asked<'_>,
    output: &Output,
) -> Result<(), Error> {
    // With the content of the requests its tests send, read from the
    // configuration's files as `atomos test` reads them (roadmap M3.150) --
    // before anything is started, so that a file that is not there is said
    // wherever the build runs.
    let carried = requests::carried(placed, beside)?;
    match testable(placed, &needed::missing()) {
        Ok(path) => {
            let run = workspace(&cache_root(asked.building.cache)?, path)?;
            let display = path.display().to_string();
            let test = || tested((path, &display), &carried, &run, asked, output);
            alone((&display, &carried, &[]), asked, output, test)
        }
        Err(untested) => {
            crate::reading::warn(output, &untested);
            Ok(())
        }
    }
}

/// The UKI a build placed, which its test starts, or why it is not tested
/// here: what this machine lacks to start one.
fn testable<'a>(path: &'a Path, missing: &[String]) -> Result<&'a Path, Warning> {
    if missing.is_empty() {
        Ok(path)
    } else {
        Err(Warning::new(
            &warnings::NOT_TESTED,
            format!(
                "{} was built and not tested: this machine cannot start the machines a test \
                 needs: {}",
                path.display(),
                missing.join("; ")
            ),
        ))
    }
}

/// The system credential `atomos.<name>` holding `value`, a file of its own
/// in `at`, `<name>.credential`, as systemd takes one handed through the
/// firmware: `io.systemd.credential:<name>=<value>` (smbios-type-11(7)).
///
/// # Errors
///
/// Where the file cannot be written.
fn credential(at: &Path, name: &str, value: &str) -> Result<PathBuf, Error> {
    let file = at.join(format!("{name}.credential"));
    std::fs::write(
        &file,
        format!("io.systemd.credential:atomos.{name}={value}"),
    )
    .with_context(|| format!("writing {}", file.display()))
    .map(|()| file)
}

/// What the prober is handed beside what the image carries: from the keys
/// directory, the instance's root, which it asks a site of the internal CA's
/// by (Q-198), the files of the devices it joins as, and the keys the build
/// made the accounts, which it logs in with (Q-159) -- each where the
/// directory holds it -- and the terms of the provider it stands for, the
/// secret from the test's copy of the vault among them (Q-135, Q-170).
#[derive(Clone, Copy, Default)]
struct Beside<'a> {
    authority: Option<&'a str>,
    devices: Option<&'a str>,
    logins: Option<&'a str>,
    /// What of the world the prober stands for with the test's copy of the
    /// vault: the provider, and the DNS threat feeds it fetches (decision
    /// 0089).
    stood: Option<&'a handing::Stood>,
    /// The claims the run leaves out, an id a line -- handed to both
    /// machines.
    left_out: Option<&'a str>,
    /// The line the image's test daemon says at `warning` as it begins
    /// (`--warn`): handed to the image alone.
    warn: Option<&'a str>,
    /// The networks the image joins that another machine of the project
    /// runs, each with the image's name: handed to the prober.
    provided: Option<&'a str>,
    /// What the prober stands for beside the image's own world: the world
    /// behind the project's other machines.
    besides: Option<&'a Besides>,
    /// That the prober asks no round of its own: on the boot that breaks
    /// what the image claims, which breaks what the first boot found held,
    /// a claim at a time.
    unasked: bool,
}

/// What a boot of the image is made from: the image and what it carries,
/// the daemon laid over it, the copy of its vault it opens, and the prober.
struct Boot<'a> {
    path: &'a Path,
    display: &'a str,
    carried: &'a Carried,
    root: &'a Path,
    /// The daemon laid over it, and the files its tests place (roadmap
    /// M3.151).
    testd: fixtures::Daemon<'a>,
    shadow: Option<&'a Shadow>,
    /// The stand-in for atomos Setup's program, where its TPM opens its
    /// vault (decision 0258 as amended 2026-12-23): `atomos-test-setup`,
    /// beside the daemon.
    setup: Option<&'a [u8]>,
    /// The prober: its disk, the UKI it is started from and its firmware.
    prober: Option<&'a building::Prober>,
    /// What the prober is handed from the keys directory.
    keys: Beside<'a>,
    /// The firmware that trusts its db key, and the run's own key.
    enrolled: &'a enrolling::Enrolled,
    memory: Option<NonZeroU64>,
    /// Whether every frame of the image's cards is kept, in the first boot,
    /// for what crossed the wires to be looked through.
    capture: bool,
    /// The project's other machines, booted beside it.
    neighbours: &'a [Neighbour],
    /// How the prober finds it where a neighbour runs a network.
    found: Found<'a>,
    /// The claims answered and not broken in the breaking run, each with the
    /// `--unbroken` that said it.
    unbroken: &'a BTreeMap<String, String>,
    /// What the run keeps across the image's boots.
    kept: Kept,
}

/// A wire's two ends: what the image's card on it is plugged into, and what
/// the prober's is.
type Ends = (Network, Network);

impl Boot<'_> {
    /// Who pulls whom of the machines it boots (Q-454): each hub among the
    /// image and its neighbours, by the hub each machine's world names --
    /// the image's own, and each neighbour's by its place -- and the
    /// machines booted that it pulls.
    fn pulls(&self) -> Vec<pulling::Pulls> {
        let names: Vec<&str> = self
            .neighbours
            .iter()
            .map(|beside| beside.name.as_str())
            .collect();
        let pullings = std::iter::once((None, &self.carried.hub))
            .chain(
                self.neighbours
                    .iter()
                    .enumerate()
                    .map(|(at, beside)| (Some(at), &beside.carried.hub)),
            )
            .filter_map(|(said_by, hub)| hub.as_ref().map(|hub| (said_by, hub)));
        pulling::pulls((self.found.named, &names), pullings)
    }

    /// `during` run while each hub among the image -- on its line `image`
    /// -- and its neighbours `running` (Q-454) pulls the machines beside it
    /// as the test goes on ([`pulling`]) -- a hub's stop, halt or silence
    /// said with what `during` came to; the neighbours stopped once it ran.
    /// `during` is handed the other members of the machine's cluster among
    /// them, none where there are none ([`booting::members_of`]), which a
    /// disturbance stops a while (decision 0148): held apart from the hubs'
    /// lines, which are asked meanwhile. At the run's normal end -- `during`
    /// and the hubs' asking came to an end that is no error -- each neighbour
    /// is `ended` on purpose, the run's own end of it declared
    /// (`atomos_test_answer::lost`), before it is dropped; a run that failed
    /// drops them with no word.
    fn pulled_meanwhile<N: pulling::Line + pulling::Beside, T>(
        &self,
        running: Vec<N>,
        image: Option<&std::sync::Arc<lending::DaemonLine>>,
        during: impl FnOnce(&[N]) -> Result<T, Error>,
        ended: impl Fn(&mut N) -> Result<(), Error>,
    ) -> Result<T, Error> {
        let pulls = self.pulls();
        let names = self
            .neighbours
            .iter()
            .map(|beside| beside.name.as_str())
            .take(running.len());
        let hubs: Vec<&str> = pulls.iter().filter_map(pulling::Pulls::neighbour).collect();
        let members = booting::members_of(names, &self.carried.cluster, &hubs);
        let lines: Vec<_> = running.iter().map(pulling::Beside::daemon).collect();
        // The members held apart, in their order; every other in its place,
        // which the pulls name it by.
        let (mut places, mut set_apart) = (Vec::new(), Vec::new());
        for (index, machine) in running.into_iter().enumerate() {
            if members.contains(&index) {
                set_apart.push(machine);
                places.push(None);
            } else {
                places.push(Some(machine));
            }
        }
        let came = {
            let hubs = pulling::hubs(
                pulls,
                image,
                places.iter_mut().map(Option::as_mut).collect(),
                &lines,
            );
            pulling::pulled(hubs, || during(&set_apart))?
        };
        for machine in places.iter_mut().flatten().chain(set_apart.iter_mut()) {
            ended(machine)?;
        }
        Ok(came)
    }
}

/// The image's wires another machine of the project shares, each by its
/// index: its card's port on the segment's switch, and the prober's.
type Shared = BTreeMap<usize, Ends>;

/// What the image's wires are plugged into: each, in its order, a switch's
/// port for its card and what the prober's card on it is plugged into -- a
/// port of the same switch, or, where a provider stands on the wire, the
/// provider's side of the world beyond it.
struct Wiring<'a> {
    plugged: &'a [Ends],
    /// The prober's cards beyond the image's wires: the world behind a
    /// neighbour.
    beyond: &'a [Card],
}

/// What the project's other machines are beside the image under test: the
/// switch on each segment one of them is on, what the image's and the
/// prober's cards are on there, each neighbour's cards, and the
/// networks one of them runs that the image joins.
#[derive(Default)]
struct Besides {
    switches: Vec<switch::Switch>,
    /// The providers in front of a neighbour's dialled way out, which the
    /// prober stands beyond as the world, each by the name its log is kept
    /// under, `provider.<network>`: kept for as long as the machines beside
    /// the image run.
    providers: Vec<(String, atomos_provider_simulator::Concentrator)>,
    shared: Shared,
    cards: Vec<Vec<Card>>,
    provided: String,
    /// The prober's cards on a neighbour's way out, where it stands as the
    /// world behind that machine as it does behind one tested alone.
    world_cards: Vec<Card>,
    /// What the prober is handed of those networks beside the image's: a
    /// network's line, and a wire's.
    world_networks: String,
    world_wires: String,
    /// The neighbours' resolvers, clocks and pages, which the world it
    /// stands for answers as well: a line each, as a world file writes it.
    world: String,
    /// The neighbours' time servers and the hosts of their pages, which the
    /// world's certificate is for.
    certified: Vec<String>,
}

/// What one line tells of one claim: the claim, `<id> [<origin>]`, how it
/// came out and why.
struct Told {
    id: String,
    what: String,
    outcome: Outcome,
    why: String,
}

/// The members `image` carries itself: those the list on its ESP names
/// whose partitions its own table holds -- a disk `atomos install` wrote
/// lists its own member so (Q-370). The list is cut to their lines: a
/// member it names on another disk is none the image carries, and the
/// disk `atomos test` stands in for it is listed in its place, each member
/// once, as the machine reads the list.
///
/// # Errors
///
/// A list the machine could not read.
fn held(image: &mut read::Image) -> Result<Vec<atomos_pool_members::members::Listed>, Error> {
    let Some(bytes) = &image.members else {
        return Ok(Vec::new());
    };
    let text = std::str::from_utf8(bytes)
        .map_err(|_| anyhow!("the list of its pools' members is not text"))?;
    let listed = atomos_pool_members::members::read(text)
        .map_err(|why| anyhow!("the list of its pools' members, {why}"))?;
    // The reader takes a line for each member, in their order.
    let (lines, own): (String, Vec<_>) = text
        .lines()
        .zip(listed)
        .filter(|(_, member)| image.partitions.contains(&member.partition))
        .map(|(line, member)| (format!("{line}\n"), member))
        .unzip();
    image.members = Some(lines.into_bytes());
    Ok(own)
}

/// What `path` carries: its format, its UKI, and the UKI's claims, networks,
/// world and command line, with the wires its networks need.
fn carried(path: &Path) -> Result<Carried, Error> {
    let display = path.display();
    let mut image = read::image(path)?;
    let section = |section: Section| -> Result<String, Error> {
        let bytes = uki::carried(&image.uki, section)
            .with_context(|| format!("{display}: reading its {} section", section.word()))?;
        String::from_utf8(bytes.to_vec())
            .with_context(|| format!("{display}: its {} section is not text", section.word()))
    };
    let claims = claims(&section(Section::Claims)?).map_err(|why| anyhow!("{display}: {why}"))?;
    let networks = section(Section::Networks)?;
    let world = section(Section::World)?;
    let cmdline = section(Section::Cmdline)?;
    let cmdline = crate::slot::as_given(&cmdline);
    let fitted = atomos_image_names::fitted_for_a_test(cmdline);
    let system = match image.format {
        Format::Uki => Some(crate::slot::beside(path, cmdline)?),
        _ => None,
    };
    // The members the disk carries itself, as one `atomos install` wrote
    // does: none is stood in for them, and the list the machine starts from
    // keeps only theirs of the image's (Q-370).
    let own = held(&mut image).map_err(|why| anyhow!("{display}: {why}"))?;
    // The least memory its build recorded beside it, where it did -- a
    // member of a cluster needs k3s's beside the system's (decision 0148)
    // -- and the system's alone where no record is: a record there that
    // does not read is said, never taken for none.
    let needs = path
        .with_extension("manifest.json")
        .exists()
        .then(|| crate::doctor::required(path))
        .transpose()?;
    let processors = needs
        .as_ref()
        .and_then(|needs| std::num::NonZeroU32::new(needs.minimum.cores))
        .unwrap_or(std::num::NonZeroU32::MIN);
    let bindings = atomos_config::expectations::wire::bindings(&networks)
        .map_err(|why| anyhow!("{display}: its networks, {why}"))?;
    let stood_in = atomos_config::expectations::wire::world_read(&world)
        .map_err(|why| anyhow!("{display}: its world, {why}"))?;
    let (floor, nvme) = stood_in
        .floor
        .map_or((0, 0), |floor| (floor.memory, floor.nvme));
    // Raised to the floor its world holds the machine to, where that is
    // more (Q-513).
    let memory = plan::memory(
        image.uki.len() as u64,
        plan::at_least(needs.as_ref().map(|needs| needs.minimum.memory), floor),
    );
    let (on_radios, on_wires): (Vec<_>, Vec<_>) = bindings.into_iter().partition(|binding| {
        stood_in
            .radios
            .iter()
            .any(|radio| radio.network == binding.network)
    });
    let mut wires = plan::wires(&on_wires).map_err(|why| anyhow!("{display}: {why}"))?;
    let radios = plan::radios(&stood_in.radios, &on_radios, &mut wires)
        .map_err(|why| anyhow!("{display}: {why}"))?;
    // A virtual machine's pools are partitions of the disk laid around its
    // UKI; a disk -- one the installer wrote -- holds its own.
    let partitions = if system.is_some() {
        stand_in::partitions(&stood_in.partitions)?
    } else {
        Vec::new()
    };
    Ok(Carried {
        image,
        sources: None,
        system,
        memory,
        nvme,
        processors,
        claims,
        networks,
        world,
        fitted,
        serial_console: atomos_test_image::fitting::read_on_its_serial_console(
            cmdline.trim_end_matches(['\0', '\n']),
        ),
        vault: stood_in.vault,
        providers: stood_in.providers,
        clocks: stood_in.clocks,
        pages: stood_in.pages.into_iter().map(|page| page.host).collect(),
        members: stand_in::drawn(&stood_in.pools, &own)?,
        partitions,
        keeper: stood_in.keeper,
        tunnels: stood_in.tunnels,
        names: stood_in
            .names
            .into_iter()
            .map(|(name, address)| {
                let address = address
                    .map(|address| {
                        address.parse().map_err(|_| {
                            anyhow!("{display}: its world names {name} at {address:?}, no address")
                        })
                    })
                    .transpose()?;
                Ok((name, address))
            })
            .collect::<Result<_, Error>>()?,
        radios,
        feeds: stood_in.feeds,
        hub: stood_in.hub,
        cluster: stood_in.members,
        linked: stood_in.linked,
        wires,
    })
}

/// Every claim of `text`, the claims file an image carries.
///
/// # Errors
///
/// A line that is no claim -- of a file this atomos cannot read, or one
/// damaged on the way -- named with the field it fails at, and how many
/// more there are: a claim nobody reads would be answered by nobody, and
/// the image is refused before it boots.
fn claims(text: &str) -> Result<Vec<Claim>, String> {
    let (claims, unreadable) = atomos_test_world::claim::read(text);
    match unreadable.split_first() {
        None => Ok(claims),
        Some((first, [])) => Err(atomos_error::said(first)),
        Some((first, rest)) => Err(format!(
            "{}, and {} more line(s) that are no claim",
            atomos_error::said(first),
            rest.len()
        )),
    }
}

/// Whether the prober said a claim about itself does not hold.
fn prober_doubts_itself(said: &str) -> bool {
    said.lines().any(|line| line.contains("TESTD failed "))
}

#[cfg(test)]
mod tests;
