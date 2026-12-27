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
mod leaving;
pub(crate) mod measuring;
mod needed;
mod network_state;
mod plan;
mod pulling;
mod qemu;
pub(crate) mod record;
mod report;
mod requests;
mod running;
mod stand_in;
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

use self::booting::run_beside;
use self::building::workspace;
use self::running::tested;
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
/// M15.49), what `cargo xtask bench` sums a test by: the prober started, the
/// machine started, its claims asked from inside and from the networks, the
/// operator's tests, the floods counted, the services measured, the claims
/// broken, the disturbances.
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
/// Its services stopped and what of their code ran read, in a coverage run.
const MEASURED: Timed = Timed::phase("measured");
/// Each claim that held broken, asked, mended and asked again.
const BROKEN: Timed = Timed::phase("broken");
/// A disturbance, and every claim asked again after it.
const DISTURBED: Timed = Timed::phase("disturbed");

/// How much of a file is read to tell a configuration from an image.
pub(crate) const LOOKED_AT: usize = 4096;

/// What the command line said, beyond the image.
#[derive(Clone, Copy)]
pub(crate) struct Asked<'a> {
    /// The image's memory, in mebibytes, where the command line says.
    pub(crate) memory: Option<NonZeroU64>,
    /// The record of the run every report is written from, where a report
    /// is asked for: one for every machine the command tests.
    pub(crate) recording: Option<&'a record::Recording>,
    /// The file the machine is described in and its project's, where it was
    /// built from them: where the record says its claims were declared.
    pub(crate) declared: Declared<'a>,
    /// For an image whose vault opens at boot, the vault it was built with,
    /// which the test opens a copy of (Q-170); and how its passphrase is had.
    pub(crate) vault: Option<&'a Path>,
    /// The passphrase `vault` opens with, where the build that made it --
    /// a machine of a project's own vault -- knows it, rather than asking.
    pub(crate) opened: Option<&'a SecretBox<str>>,
    pub(crate) asking: &'a crate::vault::Asking,
    /// Whether the image is booted once more, once every claim held, to break
    /// each and ask it again (Q-239): unless `--leave-out breaking` says not.
    pub(crate) breaking: bool,
    /// What is left out of what is done to the machine once every claim held
    /// (Q-187): nothing, unless told.
    pub(crate) left_out: &'a [LeftOut],
    /// The claims answered and not broken in the breaking run (measurement
    /// 0073): none, unless told.
    pub(crate) unbroken: &'a [Unbroken],
    /// The devices' own files the prober stands on their networks as
    /// (Q-251).
    pub(crate) borrowed: &'a [Borrowed],
    /// Where the instance's root is kept, which the sites of the internal
    /// CA's are asked by: the keys directory named, or the one beside the
    /// configuration -- for a machine of a project, the project's, above the
    /// machine's own.
    pub(crate) root: Option<&'a Path>,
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
    if reports.is_empty() {
        return Ok(None);
    }
    record::Recording::new(reports, std::time::SystemTime::now()).map(Some)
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
fn named(place: &crate::reading::Place) -> String {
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

/// The prober's memory: Debian, nmap, and a namespace per wire.
const PROBER_MEMORY: NonZeroU64 = atomos_qemu::machine::mebibytes(1536);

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
    /// The system for its slot, where the image is a UKI whose command line
    /// names one: the files the build wrote beside it (decision 0061). A
    /// disk carries its own.
    system: Option<crate::slot::Slot>,
    /// The other members of its cluster, by name (decision 0148): one booted
    /// beside it is taken away a while.
    cluster: Vec<String>,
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
    claims: String,
    networks: String,
    world: String,
    /// Whether it is a test image already, which is booted as it is.
    fitted: bool,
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
    /// The file systems it mounts by their label or their UUID, each of
    /// which the test stands for with a blank disk of its own (M3.24).
    mounts: Vec<atomos_config::expectations::wire::StandIn>,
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
    /// The display adapter it is started with: one where something shows
    /// on its screen, a kiosk or a desktop, whose claims about the screen
    /// hold only where it has one, as the acceptance tests start it.
    display: atomos_qemu::machine::Display,
    wires: Vec<plan::Wire>,
}

impl Carried {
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

    /// The disks the test stands in for the file systems the image mounts
    /// and for its pools' members ([`stand_in::made`]), in `run` and named
    /// after `machine`, the one it is started as -- `display` in what is said
    /// where one cannot be made. The image under test and every neighbour
    /// beside it are given them alike: the list on the disk it starts from
    /// ([`Self::disk`]) names each member, and its pools wait for them at
    /// boot (PF-1).
    fn stood_in(&self, run: &Path, machine: &str, display: &str) -> Result<Vec<PathBuf>, Error> {
        stand_in::made(run, machine, &self.mounts, &self.members)
            .with_context(|| format!("{display}: the disks of its mounts and pools"))
    }

    /// The disks the machine `machine` is started with beside its own, made
    /// in `run`: the stand-ins of its mounts and pools ([`Self::stood_in`])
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
    /// (`updates:hardware`). Never one stood in for a mount or a pool: it
    /// holds nothing, and is found by nothing the machine mounts.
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
            |system| Some(system.loader()),
        )
    }

    /// Its host name, as it claims to have written it -- where it has one
    /// of its own: a class's device makes its own at boot (Q-273).
    fn host_name(&self) -> Option<String> {
        self.claims
            .lines()
            .find_map(|line| match line.split('\t').collect::<Vec<_>>()[..] {
                [
                    "system:hostname/file",
                    _,
                    _,
                    "file-equals",
                    "/etc/hostname",
                    name,
                ] => Some(name.to_owned()),
                _ => None,
            })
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
pub(crate) fn test(
    place: &crate::reading::Place,
    asked: &Asked<'_>,
    output: &Output,
) -> Result<(), Error> {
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
        return built_then_tested(place, asked, output);
    };
    let carried = carried(path)?;
    let run = workspace(&cache_root(asked.building.cache)?, path)?;
    tested(
        (path, &path.display().to_string()),
        &carried,
        &run,
        asked,
        output,
    )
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
}

/// `atomos test <configuration>`'s build (Q-185): the image it describes
/// built as `atomos build` builds it -- its keys beside it, its route and
/// summary -- into a directory of its own in the cache rather than beside
/// it.
fn built_for_a_test(
    place: &crate::reading::Place,
    (asked, command): (&Asked<'_>, &crate::cache::Commanding),
    output: &Output,
) -> Result<Built, Error> {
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
    let keys = asked.building.keys.cloned().unwrap_or_else(|| place.keys());
    let root = place.root_in(asked.building.keys);
    let run = workspace(command.root(), place.file())?;
    let named = run.join("image");
    let made = crate::build::build(
        place,
        (
            &Where {
                output: Some(&named),
                keys: Some(&keys),
                ..asked.building
            },
            command,
        ),
        Inputs::NOW,
        Wanted::ATest,
        (output, asked.asking),
        Afterwards::Told,
    )?;
    Ok(Built {
        place: place.clone(),
        run,
        made,
        vault,
        keys,
        root,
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
        let (vault, opened) = match &self.made.vault {
            Some((own, passphrase)) => (own.as_path(), Some(passphrase)),
            None => (self.vault.as_path(), None),
        };
        let asked = &Asked {
            vault: Some(vault),
            opened,
            root: Some(&self.root),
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
            .filter(|network| !theirs.contains(network))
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

    /// It, as another machine of its project boots it beside one under test.
    fn beside(&self, name: &str) -> Result<Neighbour, Error> {
        let uki = &self.made.uki;
        let carried = carried(uki)?;
        let file = self.place.file().display().to_string();
        Ok(Neighbour {
            name: name.to_owned(),
            fixtures: fixtures::beside(&carried.world, &self.made.sources)?,
            carried,
            path: uki.clone(),
            vault: handing::copy_of(self.made.vault.as_ref())?,
            another: false,
            enrolled: enrolling::enrolled(Some(&self.keys), &file)?,
        })
    }
}

/// `atomos test <configuration>` (Q-185): the image it describes built as
/// `atomos build` builds it, then tested in the directory it was built in --
/// removed with the run's other files once the test passed; kept with them,
/// for a second look, when it did not.
fn built_then_tested(
    place: &crate::reading::Place,
    asked: &Asked<'_>,
    output: &Output,
) -> Result<(), Error> {
    let places = std::slice::from_ref(place);
    let held = (places, asked.building.cache_size);
    crate::cache::Commanding::holding(asked.building.cache, held, Some(output), |command| {
        let built = built_for_a_test(place, (asked, command), output)?;
        let neighbours = built.sampled(Vec::new(), output)?;
        built.tested(&built.run, (&neighbours, None), asked, output)
    })
}

/// `atomos test <project>`: every machine of the project built once, then
/// each tested with the others booted beside it on the segments they share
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
    places: &[crate::reading::Place],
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
    let held = (places, asked.building.cache_size);
    crate::cache::Commanding::holding(asked.building.cache, held, Some(output), |command| {
        built_and_tested(places, (under_test, parallel), (asked, command), output)
    })
}

/// [`project`]'s machines built, in the cache `command` holds, then tested.
fn built_and_tested(
    places: &[crate::reading::Place],
    (under_test, parallel): (Option<&str>, Option<NonZeroUsize>),
    (asked, command): (&Asked<'_>, &crate::cache::Commanding),
    output: &Output,
) -> Result<(), Error> {
    let mut built = Vec::with_capacity(places.len());
    for place in places {
        let crate::reading::Place::Machine { name, .. } = place else {
            bail!("{} is no machine of a project", place.file().display());
        };
        built.push((
            name.as_str(),
            built_for_a_test(place, (asked, command), output)?,
        ));
    }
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

/// What the test of the image that carries `carried` needs of the host
/// at once, with `neighbours` booted beside it, as `asked`: the image in
/// its memory, every neighbour in its own and the prober in its, where the
/// image has wires; and its claims asked once, twice again for each
/// disturbance -- while degraded and once clear -- and once more where
/// the breaking run asks them.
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
    let image = (
        asked.memory.unwrap_or(carried.memory).get(),
        carried.processors.get(),
    );
    let prober = (!carried.wires.is_empty()).then_some((PROBER_MEMORY.get(), 1));
    let beside = neighbours.iter().map(|neighbour| {
        (
            neighbour.carried.memory.get(),
            neighbour.carried.processors.get(),
        )
    });
    let disturbances =
        disturbing::Disturbance::chosen(asked.left_out, carried.world_beside(neighbours)?);
    let count = |count: usize| u64::try_from(count).unwrap_or(u64::MAX);
    let breaking = u64::from(asked.breaking && !carried.fitted);
    let rounds = 1 + 2 * count(disturbances.len()) + breaking;
    Ok(concurrency::Need::of(
        std::iter::once(image).chain(prober).chain(beside),
        count(carried.claims.lines().count()),
        rounds,
    ))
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
        Ok(path) => tested(
            (path, &path.display().to_string()),
            &carried,
            &workspace(&cache_root(asked.building.cache)?, path)?,
            asked,
            output,
        ),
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
    /// What its test records, where a report is asked for.
    recorder: &'a record::Recorder<'a>,
}

/// A wire's two ends: what the image's card on it is plugged into, and what
/// the prober's is.
type Ends = (Network, Network);

impl Boot<'_> {
    /// `during` run while the hub that pulls the machine, of its neighbours
    /// `running` (Q-454), pulls it as the test goes on ([`pulling`]), asked
    /// on `line` -- its stop or halt said with what `during` came to; the
    /// neighbours stopped once it ran. `during` is handed the other members
    /// of the machine's cluster among them, none where there are none
    /// ([`booting::members_of`]), which a disturbance stops a while (decision
    /// 0148): set apart from the hub's line, which is asked meanwhile.
    fn pulled_meanwhile<L: Send, T>(
        &self,
        running: Vec<L>,
        line: pulling::Line<L>,
        during: impl FnOnce(&[L]) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let hub = self.carried.hub.as_ref();
        let names: Vec<&str> = self
            .neighbours
            .iter()
            .map(|beside| beside.name.as_str())
            .take(running.len())
            .collect();
        let members = booting::members_of(
            names.iter().copied(),
            &self.carried.cluster,
            hub.map(|pulling| pulling.name.as_str()),
        );
        // The members moved last, in their order: the hub found among the
        // others before them, by their names.
        let (mut others, mut set_apart) = (Vec::new(), Vec::new());
        let mut kept = Vec::new();
        for (index, machine) in running.into_iter().enumerate() {
            if members.contains(&index) {
                set_apart.push(machine);
            } else {
                kept.push(names.get(index).copied().unwrap_or_default());
                others.push(machine);
            }
        }
        let hub = pulling::hub(hub, kept, &mut others);
        pulling::pulled(hub, line, || during(&set_apart))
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
fn held(image: &mut read::Image) -> Result<Vec<atomos_pools_model::members::Listed>, Error> {
    let Some(bytes) = &image.members else {
        return Ok(Vec::new());
    };
    let text = std::str::from_utf8(bytes)
        .map_err(|_| anyhow!("the list of its pools' members is not text"))?;
    let listed = atomos_pools_model::members::read(text)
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
    let claims = section(Section::Claims)?;
    let networks = section(Section::Networks)?;
    let world = section(Section::World)?;
    let cmdline = section(Section::Cmdline)?;
    let fitted =
        atomos_test_image::fitting::fitted_for_a_test(cmdline.trim_end_matches(['\0', '\n']));
    let system = match image.format {
        Format::Uki => Some(crate::slot::Slot::beside(path, &cmdline)?),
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
        system,
        memory,
        nvme,
        processors,
        claims,
        networks,
        world,
        fitted,
        vault: stood_in.vault,
        providers: stood_in.providers,
        clocks: stood_in.clocks,
        pages: stood_in.pages.into_iter().map(|page| page.host).collect(),
        mounts: stood_in.mounts,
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
        display: shown_on(&stood_in.screens),
        cluster: stood_in.members,
        wires,
    })
}

/// The display adapter a machine that shows `screens` is started with:
/// the one the acceptance tests start a kiosk and a desktop with where
/// anything shows on its screen ([`atomos_qemu::machine::Display::for_screen`]).
fn shown_on(screens: &[atomos_config::expectations::wire::Shown]) -> atomos_qemu::machine::Display {
    atomos_qemu::machine::Display::for_screen(!screens.is_empty())
}

/// Whether the prober said a claim about itself does not hold.
fn prober_doubts_itself(said: &str) -> bool {
    said.lines().any(|line| line.contains("TESTD failed "))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_image::uki::Section;

    use super::running::lines_of;
    use super::{Declared, Report, a_configuration, prober_doubts_itself, testable};
    use crate::command_line::arguments::ReportFormat;

    /// An image that carries `networks` and `claims` and is wired by
    /// `wires`, and nothing else: a UKI of no bytes.
    pub(super) fn wired(
        networks: &str,
        claims: &str,
        wires: Vec<super::plan::Wire>,
    ) -> super::Carried {
        super::Carried {
            image: atomos_image::read::Image {
                format: atomos_image::read::Format::Uki,
                uki: Vec::new(),
                started: None,
                members: None,
                partitions: Vec::new(),
                entry: None,
            },
            system: None,
            memory: super::plan::memory(0, 0),
            nvme: 0,
            processors: std::num::NonZeroU32::MIN,
            claims: claims.to_owned(),
            networks: networks.to_owned(),
            world: String::new(),
            fitted: false,
            vault: None,
            providers: Vec::new(),
            clocks: Vec::new(),
            pages: Vec::new(),
            mounts: Vec::new(),
            members: Vec::new(),
            partitions: Vec::new(),
            keeper: None,
            tunnels: Vec::new(),
            names: Vec::new(),
            radios: Vec::new(),
            feeds: Vec::new(),
            hub: None,
            display: atomos_qemu::machine::Display::None,
            cluster: Vec::new(),
            wires,
        }
    }

    /// A wire whose prober's card is `prober`, carrying `network` untagged.
    pub(super) fn wire(prober: &str, network: &str) -> super::plan::Wire {
        super::plan::Wire {
            placed: super::plan::Placed::Anywhere,
            card: "52:54:00:00:00:01".to_owned(),
            prober: prober.to_owned(),
            carries: vec![(network.to_owned(), false)],
        }
    }

    #[test]
    fn every_machine_of_a_test_is_given_its_own_disks_for_its_mounts_and_pools() {
        // PF-1: a neighbour with a pool waited a minute at boot for the
        // members its ESP listed and no disk held. The image and each
        // neighbour are given theirs in one run's directory, apart.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let mut carried = wired("", "", Vec::new());
        carried.mounts = vec![atomos_config::expectations::wire::StandIn {
            by_uuid: false,
            name: "atomos-work".to_owned(),
            subvolume: None,
            path: "/srv/work".to_owned(),
        }];
        carried.members = super::stand_in::drawn(
            &[atomos_config::expectations::wire::Members {
                pool: "data".to_owned(),
                disks: 1,
                least: 0,
            }],
            &[],
        )
        .expect("drawn");
        let image = carried.stood_in(at, "image", "gw01").expect("the image's");
        let neighbour = carried
            .stood_in(at, "files", "files")
            .expect("the neighbour's");
        assert_eq!(
            image,
            [
                at.join("image.standin0.raw"),
                at.join("image.member-data-1.raw")
            ]
        );
        assert_eq!(
            neighbour,
            [
                at.join("files.standin0.raw"),
                at.join("files.member-data-1.raw")
            ]
        );
        assert!(image.iter().chain(&neighbour).all(|disk| disk.is_file()));
        // And where one cannot be made, the machine it was for is named.
        let refused = carried
            .stood_in(&at.join("absent"), "files", "files")
            .expect_err("no directory");
        assert_eq!(
            refused.to_string(),
            "files: the disks of its mounts and pools"
        );
    }

    #[test]
    fn a_machine_tested_alone_depends_on_the_world_on_each_network_it_is_wired_to() {
        // Alone, every network it joins is the world's: the prober leases
        // it an address on the one it joins by DHCP and is wired to, and
        // resolves for it -- and on one it is not wired to, nothing.
        let networks = "wan\tconsumer\tdhcp\t-\texposed\t-\t-\t-\t-\t-\n\
                        lan\tprovider\t10.0.0.1/24\t-\t-\t-\t-\t-\t-\t-\n";
        let alone = |networks: &str, on: &str| {
            wired(networks, "", vec![wire("52:54:00:00:00:02", on)]).world_beside(&[])
        };
        let world = alone(networks, "wan").expect("networks");
        assert!(world.leases && world.resolves, "{world:?}");
        assert!(!world.dials && !world.aired && !world.ways_out, "{world:?}");
        let world = alone(networks, "lan").expect("networks");
        assert!(!world.leases && !world.resolves, "{world:?}");
        // A line of another form is said by its number, never passed over.
        let refused =
            alone(&format!("{networks}wan\tconsumer\n"), "wan").expect_err("a wrong line");
        assert_eq!(
            refused.to_string(),
            "its networks, line 3 has no column `address`: write it, a tab before it"
        );
    }

    /// Verifies: REQ-TEST-852. Technique: partition. Oracle: specification
    /// -- the image in its memory or the one the command line names, each
    /// machine beside it in its own, the prober where the image has a wire,
    /// each with what QEMU takes beside it; its claims asked once, twice
    /// again for each disturbance, once more where it is broken.
    #[test]
    fn a_test_needs_its_image_the_machines_beside_it_and_the_prober_at_once() {
        use crate::command_line::arguments::LeftOut;
        use crate::testing::concurrency::HYPERVISOR;

        let directory = a_project_s_directory(&["desk"]);
        let at = directory.path();
        let desk = a_machine_beside(&at.join("desk"), &at.join("keys"), "desk");
        let beside = std::slice::from_ref(&desk);
        let asking = crate::vault::Asking::new(true);
        let mebibytes = |count: u64| count << 20;
        // No wire: no prober. Every disturbance but the clock's applies to
        // a machine of no network -- its cables, its disk, a reset and a
        // reboot -- and it is broken: ten rounds of its three claims.
        let alone = wired("", "a:1\nb:2\nc:3\n", Vec::new());
        let asked = super::Asked {
            memory: std::num::NonZeroU64::new(2048),
            left_out: &[LeftOut::Time],
            ..asked_plainly(&asking)
        };
        let need = super::needed(&alone, beside, &asked).expect("its networks read");
        assert_eq!(
            need.memory,
            mebibytes(2048 + desk.carried.memory.get()) + 2 * HYPERVISOR
        );
        assert_eq!(
            need.processors,
            1 + u64::from(desk.carried.processors.get())
        );
        assert_eq!(need.asks, 3 * 10);
        // On a wire, the prober beside them, in its memory and a processor
        // of its own; neither disturbed nor broken, one round.
        let on_a_wire = wired("", "a:1\n", vec![wire("52:54:00:00:00:02", "lan")]);
        let asked = super::Asked {
            breaking: false,
            left_out: &[LeftOut::Disturbing],
            ..asked_plainly(&asking)
        };
        let need = super::needed(&on_a_wire, beside, &asked).expect("its networks read");
        assert_eq!(
            need.memory,
            mebibytes(
                on_a_wire.memory.get() + desk.carried.memory.get() + super::PROBER_MEMORY.get()
            ) + 3 * HYPERVISOR
        );
        assert_eq!(
            need.processors,
            2 + u64::from(desk.carried.processors.get())
        );
        assert_eq!(need.asks, 1);
    }

    /// The machine `name` of a project as one booted beside the machine
    /// under test has it ([`super::Built::beside`]), of its build in
    /// `directory` with the db key in `keys`: an image that carries no
    /// claim, and the passphrase its build had for its vault.
    pub(super) fn a_machine_beside(directory: &Path, keys: &Path, name: &str) -> super::Neighbour {
        let (uki_of, _) = an_image_carrying(directory, "");
        let uki = directory.join("image.efi");
        std::fs::write(&uki, uki_of("")).expect("written");
        let passphrase = atomos_secret::SecretBox::from(String::from("its build's own"));
        // The vault its build wrote, which the copy beside it is read from.
        std::fs::write(directory.join("vault"), "its build's vault").expect("written");
        let built = super::Built {
            place: crate::reading::Place::File(directory.join(format!("{name}.atomos.yaml"))),
            run: directory.join("run"),
            made: crate::build::Made {
                measured: crate::testing::measuring::Measured::default(),
                uki,
                warnings: Vec::new(),
                vault: Some((directory.join("vault"), passphrase)),
                class: None,
                lock: None,
                record: directory.join("record"),
                cached: std::collections::BTreeSet::new(),
                sources: Vec::new(),
            },
            vault: directory.join("vault"),
            keys: keys.to_owned(),
            root: directory.join("root"),
        };
        built.beside(name).expect("booted beside it")
    }

    /// A directory of the test's own, with a db key in its `keys` and a
    /// directory for each of the project's machines `names`.
    pub(super) fn a_project_s_directory(names: &[&str]) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        for name in names.iter().chain(&["keys"]) {
            std::fs::create_dir(directory.path().join(name)).expect("made");
        }
        crate::testing::enrolling::tests::a_db_key(&directory.path().join("keys"));
        directory
    }

    #[test]
    fn a_machine_beside_others_leaves_them_their_networks_and_knows_a_member_of_its_cluster() {
        // Requirement: docs/planning/the-project-test-world.md, a network
        // another machine of the project runs is that machine's, not the
        // world's; decision 0148, a member of the cluster booted beside it
        // is one a disturbance can take away. Technique: partition -- the
        // neighbour a member of its cluster, then named outside it. Oracle:
        // the world alone (the test above) leases and resolves on wan; here
        // nothing of wan is the world's, and a member is said only while
        // the neighbour is one and not the hub; alone, only while every
        // other member is beside it so (decision 0148, amended 2026-12-27).
        let directory = a_project_s_directory(&["db2"]);
        let at = directory.path();
        let mut neighbour = a_machine_beside(&at.join("db2"), &at.join("keys"), "db2");
        assert_eq!(neighbour.name, "db2");
        assert!(
            neighbour.vault.is_some(),
            "its build's vault and passphrase"
        );
        neighbour.carried.networks = "wan\tprovider\t10.0.0.1/24\t-\t-\t-\t-\t-\t-\t-\n".to_owned();
        let networks = "wan\tconsumer\tdhcp\t-\texposed\t-\t-\t-\t-\t-\n";
        let mut image = wired(networks, "", vec![wire("52:54:00:00:00:02", "wan")]);
        image.cluster = vec!["db2".to_owned()];
        let world = image
            .world_beside(std::slice::from_ref(&neighbour))
            .expect("networks");
        assert!(world.member && world.alone, "{world:?}");
        assert!(!world.leases && !world.resolves, "{world:?}");
        // Another member not booted beside it: one is taken away, but the
        // start is never alone.
        image.cluster.push("node3".to_owned());
        let world = image
            .world_beside(std::slice::from_ref(&neighbour))
            .expect("networks");
        assert!(world.member && !world.alone, "{world:?}");
        // The member beside it the hub that pulls it, whose line is asked
        // meanwhile: neither.
        image.cluster.pop();
        image.hub = Some(atomos_config::expectations::wire::Pulling {
            name: "db2".to_owned(),
            pulled: "files".to_owned(),
        });
        let world = image
            .world_beside(std::slice::from_ref(&neighbour))
            .expect("networks");
        assert!(!world.member && !world.alone, "{world:?}");
        image.hub = None;
        neighbour.name = "files".to_owned();
        let world = image
            .world_beside(std::slice::from_ref(&neighbour))
            .expect("networks");
        assert!(!world.member && !world.alone, "{world:?}");
        assert!(!world.leases && !world.resolves, "{world:?}");
    }

    /// A machine started beside the one under test as a test stands for
    /// it: its name, and the names of those told an ask on their line, a
    /// list all of them share.
    struct StartedBeside {
        name: &'static str,
        told: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
    }

    /// The line to a [`StartedBeside`]'s daemon: told as a daemon is, and
    /// watched as one whose patience is over at once -- each of the asks it
    /// was told answered, held.
    const TOLD_BESIDE: super::pulling::Line<StartedBeside> = (
        |started, _| {
            let mut told = started.told.lock().expect("not poisoned");
            told.push(started.name);
            Ok(())
        },
        |started, _, _, _| {
            let told = started.told.lock().expect("not poisoned");
            let asked = told.iter().filter(|name| **name == started.name).count();
            Ok("TESTD ok backup:pulled/files [pools.holds:20]\n".repeat(asked))
        },
    );

    #[test]
    fn the_members_of_the_cluster_beside_the_machine_are_set_apart_and_the_hub_alone_is_asked() {
        // Requirement: decision 0148 -- the other members of the machine's
        // cluster booted beside it are handed to the test, which a
        // disturbance stops a while, the first alone or every one (amended
        // 2026-12-27) -- and Q-454, the hub that pulls the machine asked on
        // its own line meanwhile, a member too but never one set apart.
        // Technique: partition -- two members started before the hub, so
        // that setting them apart moves the hub's place; and no member in
        // the cluster. Oracle: the members' names handed to the test, in
        // their order, and every ask told on the hub's line alone.
        let directory = a_project_s_directory(&["db2", "node3", "keeper"]);
        let at = directory.path();
        let neighbours = [
            a_machine_beside(&at.join("db2"), &at.join("keys"), "db2"),
            a_machine_beside(&at.join("node3"), &at.join("keys"), "node3"),
            a_machine_beside(&at.join("keeper"), &at.join("keys"), "keeper"),
        ];
        let hub = || atomos_config::expectations::wire::Pulling {
            name: "keeper".to_owned(),
            pulled: "files".to_owned(),
        };
        let mut image = wired("", "", Vec::new());
        image.hub = Some(hub());
        image.cluster = vec!["keeper".to_owned(), "db2".to_owned(), "node3".to_owned()];
        let own =
            crate::testing::enrolling::enrolled(Some(&at.join("keys")), "files").expect("enrolled");
        let path = at.join("image.efi");
        let recorder = crate::testing::record::Recorder::new(
            None,
            crate::testing::record::Subject::new("files", (&path, None, None), at),
            "",
        );
        let unbroken = std::collections::BTreeMap::new();
        let boot = super::Boot {
            path: &path,
            display: "files.efi",
            carried: &image,
            root: at,
            testd: super::fixtures::Daemon::of(&[], &[]),
            shadow: None,
            setup: None,
            prober: None,
            keys: super::Beside::default(),
            enrolled: &own,
            memory: None,
            capture: false,
            neighbours: &neighbours,
            found: super::Found::default(),
            unbroken: &unbroken,
            recorder: &recorder,
        };
        let told = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let pulled = |boot: &super::Boot<'_>| {
            told.lock().expect("not poisoned").clear();
            let started = |name| StartedBeside {
                name,
                told: std::sync::Arc::clone(&told),
            };
            let running = vec![started("db2"), started("node3"), started("keeper")];
            boot.pulled_meanwhile(running, TOLD_BESIDE, |members| {
                let until =
                    std::time::Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
                while told.lock().expect("not poisoned").is_empty() {
                    assert!(std::time::Instant::now() < until, "the hub was never asked");
                    std::thread::yield_now();
                }
                Ok(members.iter().map(|member| member.name).collect::<Vec<_>>())
            })
            .expect("the test and the asking ended well")
        };
        assert_eq!(pulled(&boot), ["db2", "node3"]);
        let asked = told.lock().expect("not poisoned").clone();
        assert!(asked.iter().all(|name| *name == "keeper"), "{asked:?}");
        // No other member: nothing set apart, the hub asked all the same.
        let mut alone = wired("", "", Vec::new());
        alone.hub = Some(hub());
        alone.cluster = vec!["keeper".to_owned()];
        let boot = super::Boot {
            carried: &alone,
            ..boot
        };
        let none: [&str; 0] = [];
        assert_eq!(pulled(&boot), none);
        let asked = told.lock().expect("not poisoned").clone();
        assert!(asked.iter().all(|name| *name == "keeper"), "{asked:?}");
    }

    #[test]
    fn ids_are_a_line_each_and_a_prober_doubts_itself_by_a_failure() {
        let ids = ["mounts:mounted/srv".to_owned(), "ssh:runs".to_owned()];
        assert_eq!(lines_of(ids.iter()), "mounts:mounted/srv\nssh:runs\n");
        assert_eq!(lines_of(std::iter::empty()), "");
        assert!(prober_doubts_itself(
            "TESTD answered 3\nTESTD failed testd:prober/clock\n"
        ));
        assert!(!prober_doubts_itself("TESTD answered 3\nTESTD passed\n"));
    }

    #[test]
    fn a_report_of_the_code_that_ran_is_only_a_coverage_run_s() {
        // Decision 0277 §9. Technique: equivalence partitions of the run
        // (a coverage run, any other) and of the format (of the code that
        // ran, of the claims). Oracle: the refusal's documented sentence,
        // said before anything of the run is made.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        for format in [ReportFormat::Lcov, ReportFormat::Cobertura] {
            let file = directory.path().join(format.word());
            let asked = [Report {
                format,
                file: file.clone(),
            }];
            let Err(refused) = super::recording(&asked, false) else {
                panic!("{} begun without --coverage", format.word());
            };
            assert_eq!(
                atomos_error::said(refused.as_ref()),
                format!(
                    "--report {}={} reports the code a coverage run measured: only `atomos \
                     test --coverage` writes it",
                    format.word(),
                    file.display()
                )
            );
            assert!(!file.exists(), "nothing written");
            assert!(super::recording(&asked, true).expect("begun").is_some());
        }
        let claims = [Report {
            format: ReportFormat::Tap,
            file: directory.path().join("tap"),
        }];
        assert!(super::recording(&claims, false).expect("begun").is_some());
    }

    #[test]
    fn a_report_is_its_format_and_the_file_it_goes_to() {
        // Technique: partition -- each format, and what names none.
        // Oracle: the command's documented words, `<format>=<file>`.
        for format in ReportFormat::ALL {
            assert_eq!(
                format!("{}=out/report", format.word()).parse(),
                Ok(Report {
                    format,
                    file: "out/report".into()
                })
            );
        }
        for refused in [
            "junit",
            "junit=",
            "json=x.json",
            "report.xml",
            "=x",
            "JUnit=x",
        ] {
            let why = refused.parse::<Report>().expect_err("refused");
            assert!(
                why.contains("<format>=<file>")
                    && why.contains("ctrf, junit, tap, events, coverage, lcov, cobertura"),
                "{refused}: {why}"
            );
        }
    }

    #[test]
    fn a_machine_of_a_project_is_declared_in_its_files_and_an_image_nowhere() {
        // Technique: partition of the places. Oracle: the record's places,
        // which name the files a configuration was written in.
        let machine = crate::reading::machine_at(
            Path::new("office/atomos.project.yaml"),
            "gw",
            Path::new("office/gw.atomos.yaml"),
        );
        let declared = Declared::at(&machine);
        assert_eq!(declared.file, Some(Path::new("office/gw.atomos.yaml")));
        assert_eq!(
            declared.project,
            Some(Path::new("office/atomos.project.yaml"))
        );
        let image = crate::reading::Place::File("gw.efi".into());
        let declared = Declared::at(&image);
        assert_eq!((declared.file, declared.project), (None, None));
    }

    #[test]
    fn a_subject_is_a_project_s_machine_by_its_name_and_an_image_by_its_file() {
        // Technique: partition of the places. Oracle: the record's ids and
        // places, which a CI keeps a test's history by (decision 0277 §6).
        let run = Path::new("/var/tmp/run");
        let machine = Declared {
            file: Some(Path::new("office/gw.atomos.yaml")),
            project: Some(Path::new("office/atomos.project.yaml")),
        }
        .subject(Some("gw"), (Path::new("/cache/gw.efi"), "gw.efi"), run);
        assert_eq!(machine.name, "gw");
        assert_eq!(machine.rerun, "atomos test 'office/gw.atomos.yaml'");
        let image =
            Declared::default().subject(None, (Path::new("/srv/images/gw.efi"), "gw.efi"), run);
        assert_eq!(image.name, "gw");
        assert_eq!(image.rerun, "atomos test '/srv/images/gw.efi'");
    }

    #[test]
    fn an_image_is_named_by_its_file_however_its_path_is_written() {
        // Technique: partition of the paths -- with a directory, bare, with
        // no file name. Oracle: the stem, as a CI keeps a test's history by
        // its id across runs.
        for (path, named) in [
            ("/srv/images/gw.efi", "gw"),
            ("./gw.efi", "gw"),
            ("gw", "gw"),
            ("/", "/"),
        ] {
            assert_eq!(super::image_named(Path::new(path), path), named, "{path}");
        }
    }

    #[test]
    fn a_run_that_failed_before_anything_was_recorded_is_a_fault_of_each_machine() {
        // Technique: partition of the runs -- passed, failed with nothing
        // recorded, failed with something recorded. Oracle: the CTRF
        // document's errors.
        let directory = tempfile::Builder::new()
            .prefix("atomos-recorded-")
            .tempdir()
            .expect("a directory of the test's own");
        let places = [
            crate::reading::Place::File("/srv/images/gw.efi".into()),
            crate::reading::machine_at(
                Path::new("office/atomos.project.yaml"),
                "dmz",
                Path::new("office/dmz.atomos.yaml"),
            ),
        ];
        let errors = |tested: anyhow::Result<()>, recorded: bool| {
            let file = directory.path().join("ctrf.json");
            let recording = super::recording(
                &[Report {
                    format: ReportFormat::Ctrf,
                    file: file.clone(),
                }],
                false,
            )
            .expect("begun")
            .expect("asked for");
            if recorded {
                recording.fault("gw", "it did not start").expect("written");
            }
            let said = super::recorded(Some(&recording), (tested, &places))
                .err()
                .map(|error| atomos_error::said(error.as_ref()));
            let document: atomos_json::Value =
                atomos_json::from_str(&std::fs::read_to_string(&file).expect("written"))
                    .expect("JSON");
            let errors: Vec<String> = document["results"]["errors"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|error| error["message"].as_str().expect("said").to_owned())
                .collect();
            (said, errors)
        };
        assert_eq!(errors(Ok(()), false), (None, Vec::new()));
        // Each machine's fault, the machines in the order of their names
        // (roadmap M0.146: the same record whichever ran at once).
        assert_eq!(
            errors(Err(anyhow::anyhow!("the build failed")), false),
            (
                Some("the build failed".to_owned()),
                vec![
                    "dmz: the build failed".to_owned(),
                    "gw: the build failed".to_owned()
                ]
            )
        );
        assert_eq!(
            errors(Err(anyhow::anyhow!("the build failed")), true),
            (
                Some("the build failed".to_owned()),
                vec!["gw: it did not start".to_owned()]
            )
        );
        // Without a recording, the test's own failure alone.
        assert_eq!(
            super::recorded(None, (Err(anyhow::anyhow!("x")), &places))
                .map_err(|error| atomos_error::said(error.as_ref())),
            Err("x".to_owned())
        );
    }

    #[test]
    fn a_machine_is_named_by_the_host_name_its_image_claims_to_write() {
        // Technique: equivalence partitioning over the image's claims: the
        // file's claim among others, a class's device's, whose name is made
        // at boot and is a command's, and none. Oracle: the claims' wire
        // form (atomos_config::expectations::wire), `file-equals` with the
        // path and its content.
        let named = wired(
            "",
            "base:microcode/revision\t2\tbase\tfile-contains\t/proc/cpuinfo\tmicrocode\n\
             system:hostname/file\t1\tname:3\tfile-equals\t/etc/hostname\tgw\n",
            Vec::new(),
        );
        assert_eq!(named.host_name().as_deref(), Some("gw"));
        let device = wired(
            "",
            "system:hostname/file\t3\tname:3\tcommand-succeeds\tsh\t-c\ttest\n",
            Vec::new(),
        );
        assert_eq!(device.host_name(), None);
    }

    #[test]
    fn a_configuration_is_told_from_an_image_by_what_it_is() {
        assert!(a_configuration(b"target: vm\n"));
        // Cut where the reading stopped, in the middle of a character.
        let cut = "description: Stra\u{df}e\n".as_bytes();
        assert!(a_configuration(&cut[..cut.len() - 3]));
        // A UKI, a qcow2 and a raw disk's empty boot sector: each has a zero
        // where a configuration never does.
        assert!(!a_configuration(b"MZ\x90\0\x03\0\0\0"));
        assert!(!a_configuration(b"QFI\xfb\0\0\0\x03"));
        assert!(!a_configuration(&[0; 512]));
        assert!(!a_configuration(b"name: gw\0"));
        assert!(!a_configuration(b""));
    }

    #[test]
    fn a_build_is_tested_where_this_machine_can_start_it_and_otherwise_said_untested() {
        // Q-185: a build asked for its test is built either way; where it
        // cannot be tested, it says so -- by its warning, naming why.
        let image = Path::new("gw.efi");
        assert_eq!(testable(image, &[]), Ok(image));
        let lacking = ["/dev/kvm cannot be opened".to_owned()];
        let untested = testable(image, &lacking).expect_err("not here");
        assert_eq!(untested.id(), "not-tested");
        assert!(
            untested.text.contains("gw.efi") && untested.text.contains("/dev/kvm"),
            "{}",
            untested.text
        );
    }

    /// A UKI in `directory` as `image.efi` whose claims are `claims` and
    /// whose world is `world`, the system its command line names beside it
    /// as a build writes it (decision 0061): a UKI that carries `world`, for
    /// any world; and what the system is held to.
    pub(super) fn an_image_carrying(
        directory: &Path,
        claims: &'static str,
    ) -> (impl Fn(&str) -> Vec<u8>, atomos_image::verity::Verity) {
        let (sections_of, verity) = an_image_of_sections(directory);
        let uki_of = move |world: &str| {
            sections_of(&[
                (Section::Claims, claims.as_bytes()),
                (Section::Networks, b""),
                (Section::World, world.as_bytes()),
            ])
        };
        (uki_of, verity)
    }

    /// The sections a UKI of a test carries, each with what is in it.
    type Sections<'a> = &'a [(Section, &'a [u8])];

    /// An image whose UKI carries the sections it is handed, in their
    /// order, and its command line last, and its system beside it in
    /// `directory`: a function of the sections, and the system's verity.
    fn an_image_of_sections(
        directory: &Path,
    ) -> (
        impl Fn(Sections<'_>) -> Vec<u8>,
        atomos_image::verity::Verity,
    ) {
        use atomos_image::uki::Payload;
        let stub = atomos_testkit::uki::stub();
        let image = vec![7; 3 * atomos_image::verity::BLOCK];
        let written = atomos_image::verity::write(&image, [1; 32]).expect("held");
        std::fs::write(directory.join("image.root.raw"), &image).expect("written");
        std::fs::write(directory.join("image.root-verity.raw"), &written.partition)
            .expect("written");
        crate::slot::tests::booted_beside(directory, "image", (&stub, &written.verity));
        let verity = written.verity;
        let sections_of = move |sections: Sections<'_>| {
            // An `.osrel` naming atomos and a version first, as every
            // image's UKI carries one and systemd-boot makes an entry of
            // it: laid by the one test maker of UKIs.
            let payloads: Vec<Payload<'_>> = sections
                .iter()
                .map(|(section, data)| Payload {
                    section: *section,
                    data,
                })
                .collect();
            let line = format!("quiet {}\0", written.verity.cmdline());
            atomos_testkit::uki::sectioned(
                &atomos_testkit::uki::release_of("20261222t0304z"),
                &payloads,
                (Section::Cmdline, line.as_bytes()),
            )
        };
        (sections_of, verity)
    }

    #[test]
    fn an_image_whose_sections_cannot_be_read_is_refused_naming_the_section() {
        // Technique: error guessing -- a section left out, one that is not
        // text, networks no build writes. Oracle: the image format
        // (`docs/boot/`), each section text the build wrote.
        let directory = tempfile::tempdir().expect("a directory");
        let (sections_of, _) = an_image_of_sections(directory.path());
        let path = directory.path().join("image.efi");
        let refused = |sections: Sections<'_>| {
            std::fs::write(&path, sections_of(sections)).expect("written");
            let refused = super::carried(&path).map(drop).expect_err("refused");
            atomos_error::said(refused.as_ref())
        };
        let display = path.display();
        let said = refused(&[(Section::Claims, b"")]);
        assert!(
            said.starts_with(&format!(
                "{display}: reading its {} section",
                Section::Networks.word()
            )),
            "{said}"
        );
        let said = refused(&[(Section::Claims, b"\xff")]);
        assert!(
            said.starts_with(&format!(
                "{display}: its {} section is not text",
                Section::Claims.word()
            )),
            "{said}"
        );
        let said = refused(&[
            (Section::Claims, b""),
            (Section::Networks, b"lan\tconsumer\n"),
            (Section::World, b""),
        ]);
        assert!(
            said.starts_with(&format!("{display}: its networks, ")),
            "{said}"
        );
    }

    /// The image `made_of` makes of `networks` and `world`, written as
    /// `image.efi` in `directory`, read as a test reads it.
    fn carried_of(
        directory: &Path,
        made_of: impl Fn(Sections<'_>) -> Vec<u8>,
        (networks, world): (&[u8], &[u8]),
    ) -> Result<super::Carried, anyhow::Error> {
        let path = directory.join("image.efi");
        let uki = made_of(&[
            (Section::Claims, b"base:hostname\tgw\n"),
            (Section::Networks, networks),
            (Section::World, world),
        ]);
        std::fs::write(&path, uki).expect("written");
        super::carried(&path)
    }

    /// A network's line of the networks file, bound to `socket`.
    fn bound(network: &str, socket: &str) -> String {
        format!("{network}\t-\t-\t-\t-\t-\t{socket}\t-\t-\t-\n")
    }

    #[test]
    fn a_wlan_the_world_stands_for_is_joined_by_a_simulated_radio_on_a_wire_of_its_own() {
        // The network the world's access point broadcasts is on no wire of
        // the image's: the machine's radio takes on the hardware address
        // the image binds it to, and the access point is on a wire of its
        // own, which carries that network alone.
        let directory = tempfile::tempdir().expect("a directory");
        let (made_of, _) = an_image_of_sections(directory.path());
        let networks = bound("wlan", "52:54:00:00:00:03");
        let carried = carried_of(
            directory.path(),
            made_of,
            (
                networks.as_bytes(),
                b"radio\twlan\tatomos\twlan-passphrase\n",
            ),
        )
        .expect("carried");
        assert_eq!(carried.radios.len(), 1, "one radio");
        let aerial = &carried.radios[0];
        assert_eq!(
            (
                aerial.radio.network.as_str(),
                aerial.radio.ssid.as_str(),
                aerial.radio.entry.as_str(),
                aerial.port.as_str()
            ),
            ("wlan", "atomos", "wlan-passphrase", "52:54:00:00:00:03")
        );
        assert_eq!(
            carried
                .wires
                .iter()
                .map(|wire| (wire.card.as_str(), &wire.carries[..]))
                .collect::<Vec<_>>(),
            [(aerial.wire.as_str(), &[("wlan".to_owned(), false)][..])]
        );
    }

    #[test]
    fn an_image_whose_networks_or_radios_cannot_be_stood_for_is_refused_naming_it() {
        // Equivalence classes of the networks file: a line that is not ten
        // fields; a WLAN bound to no radio, which the test cannot give the
        // machine's address -- each refused, the image named first.
        let unreadable = tempfile::tempdir().expect("a directory");
        let (made_of, _) = an_image_of_sections(unreadable.path());
        let refused = carried_of(unreadable.path(), made_of, (b"wlan\tonly\n", b""))
            .err()
            .expect("refused");
        let told = atomos_error::said(refused.as_ref());
        assert!(
            told.starts_with(&format!(
                "{}: its networks, ",
                unreadable.path().join("image.efi").display()
            )),
            "{told}"
        );
        let unbound = tempfile::tempdir().expect("a directory");
        let (made_of, _) = an_image_of_sections(unbound.path());
        let networks = bound("wlan", "-");
        let refused = carried_of(
            unbound.path(),
            made_of,
            (
                networks.as_bytes(),
                b"radio\twlan\tatomos\twlan-passphrase\n",
            ),
        )
        .err()
        .expect("refused");
        let told = atomos_error::said(refused.as_ref());
        assert!(
            told.starts_with(&format!(
                "{}: the WLAN wlan is bound to no radio, so the image does not know which one it \
                 joins on",
                unbound.path().join("image.efi").display()
            )),
            "{told}"
        );
    }

    #[test]
    fn a_class_s_second_device_is_booted_only_where_a_machine_of_its_project_runs_its_networks() {
        // Round 15: a class is tested as a sample of two -- but on a network
        // no machine of the project runs, the prober hands its one address
        // to whoever asks, and two devices would be handed the same: one
        // device is booted, and an image of no class is left as it is.
        let directory = tempfile::tempdir().expect("a directory");
        let (made_of, _) = an_image_of_sections(directory.path());
        let networks = bound("lan", "52:54:00:00:00:05");
        carried_of(directory.path(), made_of, (networks.as_bytes(), b"")).expect("carried");
        let built = |class: Option<&str>| super::Built {
            place: crate::reading::Place::File(directory.path().join("sensor.atomos.yaml")),
            run: directory.path().join("run"),
            made: crate::build::Made {
                measured: crate::testing::measuring::Measured::default(),
                uki: directory.path().join("image.efi"),
                warnings: Vec::new(),
                vault: None,
                class: class.map(str::to_owned),
                lock: None,
                record: directory.path().join("record"),
                cached: std::collections::BTreeSet::new(),
                sources: Vec::new(),
            },
            vault: directory.path().join("vault"),
            keys: directory.path().join("keys"),
            root: directory.path().join("root"),
        };
        let output = atomos_output::Output::new(false);
        let sampled = built(Some("sensor"))
            .sampled(Vec::new(), &output)
            .expect("one device");
        assert!(sampled.is_empty(), "no second device booted");
        let unclassed = built(None).sampled(Vec::new(), &output).expect("as it is");
        assert!(unclassed.is_empty());
    }

    /// What a test is asked with where the command line says nothing: no
    /// daemon, vault, keys or neighbours named, the breaking run asked for.
    pub(super) fn asked_plainly(asking: &crate::vault::Asking) -> super::Asked<'_> {
        super::Asked {
            memory: None,
            recording: None,
            vault: None,
            opened: None,
            asking,
            breaking: true,
            left_out: &[],
            unbroken: &[],
            borrowed: &[],
            root: None,
            building: crate::program::Where::default(),
            neighbours: &[],
            found: super::Found::default(),
            sources: None,
            declared: super::Declared::default(),
            coverage: false,
            measured: None,
        }
    }

    #[test]
    fn a_coverage_run_of_an_image_is_refused_before_anything_is_asked_of_this_machine() {
        // Decision 0277 §9: a coverage run measures a machine the test
        // builds from its configuration, whose services and files it knows.
        // Technique: equivalence partition, an image named with
        // `--coverage`. Oracle: the refusal's documented sentence (the
        // manual's "How a machine is tested", "A coverage run"), said
        // before QEMU is looked for.
        let asking = crate::vault::Asking::new(true);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let image = directory.path().join("gw.efi");
        std::fs::write(&image, b"MZ\0\0an image").expect("written");
        let asked = super::Asked {
            coverage: true,
            ..asked_plainly(&asking)
        };
        let refused = super::test(
            &crate::reading::Place::File(image.clone()),
            &asked,
            &atomos_output::Output::new(false),
        )
        .expect_err("refused");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            format!(
                "--coverage measures a machine the test builds from its configuration: {} is an \
                 image, whose services and project files the run does not know",
                image.display()
            )
        );
    }

    #[test]
    fn a_configuration_s_test_named_a_vault_is_refused_before_anything_is_built() {
        // The vault a configuration's image carries is the one beside it:
        // `--vault` names an image's, and is refused, naming both -- the
        // command's own error, and the cache left as it was: no build of it
        // opened it, so none is made (decision 0091 as amended 2026-12-22).
        let asking = crate::vault::Asking::new(true);
        let named = Path::new("/srv/vaults/other.vault");
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let cache = directory.path().join("cache");
        let asked = super::Asked {
            vault: Some(named),
            building: crate::program::Where {
                cache: Some(&cache),
                ..crate::program::Where::default()
            },
            ..asked_plainly(&asking)
        };
        let place = crate::reading::Place::File(Path::new("/srv/project/gw.atomos.yaml").into());
        let refused = super::built_then_tested(&place, &asked, &atomos_output::Output::new(false))
            .expect_err("refused");
        assert!(!cache.exists(), "no cache made");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            format!(
                "--vault names the vault of an image; /srv/project/gw.atomos.yaml is a \
                 configuration, whose vault is the one beside it, {}",
                crate::vault::beside(Path::new("/srv/project/gw.atomos.yaml")).display()
            )
        );
    }

    #[test]
    fn an_image_whose_world_names_a_test_s_file_it_cannot_read_is_refused() {
        // Roadmap M3.151: a `fixture` line whose mode is no octal number is
        // no world this program wrote, and the image is refused, saying so.
        let directory = tempfile::tempdir().expect("a directory");
        let (uki_of, _) = an_image_carrying(directory.path(), "storage:imported/data\n");
        let path = directory.path().join("image.efi");
        std::fs::write(
            &path,
            uki_of("fixture\ttests:imported\t/srv/a\tsix\troot\n"),
        )
        .expect("written");
        let refused = super::carried(&path).map(drop).expect_err("refused");
        let told = atomos_error::said(refused.as_ref());
        assert!(told.contains("image.efi: its world, "), "{told}");
    }

    #[test]
    fn a_neighbour_whose_test_s_file_is_gone_from_beside_it_is_refused_before_it_boots() {
        // Roadmap M3.151: a neighbour's tests place files read where the
        // configuration its build read names them, as it boots; one gone
        // since its build is refused, saying which and where it was to be
        // placed.
        let directory = tempfile::tempdir().expect("a directory");
        let (uki_of, _) = an_image_carrying(directory.path(), "storage:imported/data\n");
        let uki = directory.path().join("image.efi");
        std::fs::write(
            &uki,
            uki_of("fixture\ttests:imported\t/srv/a.csv\t-\troot\n"),
        )
        .expect("written");
        let built = super::Built {
            place: crate::reading::Place::File(directory.path().join("neighbour.atomos.yaml")),
            run: directory.path().join("run"),
            made: crate::build::Made {
                measured: crate::testing::measuring::Measured::default(),
                uki,
                warnings: Vec::new(),
                vault: None,
                class: None,
                lock: None,
                record: directory.path().join("record"),
                cached: std::collections::BTreeSet::new(),
                sources: vec![atomos_config::inputs::TestSource {
                    claim: "tests:imported".to_owned(),
                    to: "/srv/a.csv".to_owned(),
                    directory: directory.path().to_owned(),
                    from: "a.csv".to_owned(),
                }],
            },
            vault: directory.path().join("vault"),
            keys: directory.path().join("keys"),
            root: directory.path().join("root"),
        };
        let refused = built.beside("neighbour").map(drop).expect_err("refused");
        let told = atomos_error::said(refused.as_ref());
        assert!(
            told.contains("tests:imported: reading a.csv, which it places at /srv/a.csv"),
            "{told}"
        );
    }

    #[test]
    fn a_section_of_an_image_that_is_not_text_is_said_by_its_name() {
        use atomos_image::uki::{Payload, Section, open};
        let directory = tempfile::tempdir().expect("a directory");
        let stub = atomos_testkit::uki::stub();
        let (mut uki, last) = open(
            &stub,
            &[
                Payload {
                    section: Section::Claims,
                    data: b"",
                },
                Payload {
                    section: Section::Networks,
                    data: b"",
                },
                Payload {
                    section: Section::World,
                    data: b"\xff\xfe",
                },
            ],
            Section::Cmdline,
            &[],
        )
        .expect("opened");
        uki.extend_from_slice(b"quiet\0");
        let path = directory.path().join("image.efi");
        std::fs::write(&path, last.close(uki).expect("closed")).expect("written");
        let refused = super::carried(&path).map(drop).expect_err("not text");
        assert!(
            atomos_error::said(refused.as_ref()).contains("its .world section is not text"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
    }

    #[test]
    fn an_image_s_world_names_what_its_tests_ask_for_and_the_hub_that_pulls_it() {
        // The names its operator's tests ask for, one at an address of its
        // own; and the hub that pulls it (Q-454).
        let directory = tempfile::tempdir().expect("a directory");
        let (uki_of, _) = an_image_carrying(directory.path(), "storage:imported/data\n");
        let path = directory.path().join("image.efi");
        std::fs::write(
            &path,
            uki_of(
                "name\tportal.example.net\t-\nname\tfiles.example.net\t192.0.2.7\n\
                 hub\tkeeper\tfiles\n",
            ),
        )
        .expect("written");
        let carried = super::carried(&path).expect("carried");
        assert_eq!(
            carried.names,
            [
                ("portal.example.net".to_owned(), None),
                (
                    "files.example.net".to_owned(),
                    Some(std::net::Ipv4Addr::new(192, 0, 2, 7))
                ),
            ]
        );
        assert_eq!(
            carried
                .hub
                .as_ref()
                .map(|hub| (hub.name.as_str(), hub.pulled.as_str())),
            Some(("keeper", "files"))
        );
        // A name it puts at what is no address: refused, and said.
        std::fs::write(&path, uki_of("name\tfiles.example.net\tsomewhere\n")).expect("written");
        let refused = super::carried(&path).map(drop).expect_err("no address");
        let told = atomos_error::said(refused.as_ref());
        assert!(
            told.contains("its world names files.example.net at \"somewhere\", no address"),
            "{told}"
        );
    }

    #[test]
    fn a_virtual_machine_s_pools_are_partitions_of_the_disk_laid_around_its_uki() {
        // Decision 0141: no disk stood in beside it -- its pools are on its
        // own disk, laid out around its UKI as the installer lays it, each
        // by a GUID drawn for the test and listed for the machine to find.
        let world = "partition\tdata\t1073741824\npartition\tcache\t536870912\n";
        let directory = tempfile::tempdir().expect("a directory");
        let (uki_of, _) = an_image_carrying(directory.path(), "storage:imported/data\n");
        let uki = uki_of(world);
        let path = directory.path().join("image.efi");
        std::fs::write(&path, &uki).expect("written");
        let carried = super::carried(&path).expect("carried");
        assert!(carried.members.is_empty(), "no disk stood in");
        let laid: Vec<(&str, u64)> = carried
            .partitions
            .iter()
            .map(|data| (data.name.as_str(), data.bytes))
            .collect();
        assert_eq!(laid, [("data:1", 1 << 30), ("cache:1", 512 << 20)]);
        assert_ne!(carried.partitions[0].guid, carried.partitions[1].guid);
        let (started, sector) = carried
            .disk(directory.path(), "image", (&path, &uki))
            .expect("written");
        assert_eq!(sector, super::building::SECTOR);
        let read = atomos_image::read::image(&started).expect("read back");
        for data in &carried.partitions {
            assert!(
                read.partitions.contains(&data.guid.bytes()),
                "{}",
                data.name
            );
        }
        let listed = atomos_pools_model::members::read(
            &String::from_utf8(read.members.expect("listed")).expect("text"),
        )
        .expect("a list");
        let listed: Vec<(String, u32, atomos_pools_model::members::Transport)> = listed
            .into_iter()
            .map(|member| (member.pool, member.number, member.transport))
            .collect();
        assert_eq!(
            listed,
            [
                (
                    "data".to_owned(),
                    1,
                    atomos_pools_model::members::Transport::Internal
                ),
                (
                    "cache".to_owned(),
                    1,
                    atomos_pools_model::members::Transport::Internal
                )
            ]
        );
        // The disk so laid, tested as a disk -- as one the installer wrote:
        // its partitions are its own, none drawn again, and the list the
        // machine reads names each member once.
        let again = super::carried(&started).expect("carried");
        assert!(again.partitions.is_empty(), "nothing drawn for a disk");
        assert!(again.members.is_empty(), "no disk stood in");
        // So the list over it is the disk's own, which names each once.
        let own = atomos_pools_model::members::read(
            &String::from_utf8(again.image.members.clone().expect("listed")).expect("text"),
        )
        .expect("a list that names each member once");
        assert_eq!(own.len(), 2, "{own:?}");
        again
            .disk(directory.path(), "disk", (&started, &uki))
            .expect("written");
        // A size that is no number is no world.
        std::fs::write(&path, uki_of("partition\tdata\tlarge\n")).expect("written");
        assert!(super::carried(&path).is_err());
    }

    /// Equivalence partition of a UKI's claims, the oracle the sections a
    /// build writes (`atomos_image::uki::Section`): one that carries none
    /// and one whose claims are no text are refused, each naming the
    /// section, before anything is read beside them or booted.
    #[test]
    fn an_image_without_its_claims_or_with_claims_that_are_no_text_is_refused() {
        use atomos_image::uki::{Payload, Section, open};

        let directory = tempfile::tempdir().expect("a directory");
        let stub = atomos_testkit::uki::stub();
        let path = directory.path().join("image.efi");
        for (claims, said) in [
            (None, "reading its .claims section"),
            (
                Some(b"\xff\n".as_slice()),
                "its .claims section is not text",
            ),
        ] {
            let payloads: Vec<Payload<'_>> = claims
                .map(|data| (Section::Claims, data))
                .into_iter()
                .chain([(Section::Networks, b"".as_slice()), (Section::World, b"")])
                .map(|(section, data)| Payload { section, data })
                .collect();
            let (uki, last) = open(&stub, &payloads, Section::Cmdline, &[]).expect("opened");
            std::fs::write(&path, last.close(uki).expect("closed")).expect("written");
            let Err(refused) = super::carried(&path) else {
                panic!("{said}: carried");
            };
            let refused = atomos_error::said(refused.as_ref());
            assert!(refused.contains(&format!("image.efi: {said}")), "{refused}");
        }
    }

    /// Requirement M3.150 (`atomos build --test` tests as `atomos test`
    /// does; the manual's "What a build delivers"): the content of a request is read beside the
    /// configuration the build was given, before anything is started -- so
    /// that its file not being there is said, naming the test, wherever the
    /// build runs, never a test that leaves the request unasked.
    #[test]
    fn a_build_s_test_reads_its_requests_beside_the_configuration_first() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("image.efi");
        let claims = "tests:put\t3\ttests.http:9\thttp\tlan\tlan\thttp://x/\t201\t10\tPUT\t\
                      application/json\tmissing.json\t-\n";
        let (uki_of, _) = an_image_carrying(directory.path(), claims);
        std::fs::write(&path, uki_of("")).expect("written");
        let configuration = directory.path().join("gw.atomos.yaml");
        let asking = crate::vault::Asking::new(true);
        let asked = super::Asked {
            breaking: false,
            ..asked_plainly(&asking)
        };
        let Err(refused) = super::after_a_build(
            &path,
            (&configuration, &configuration),
            &asked,
            &atomos_output::Output::new(false),
        ) else {
            panic!("tested without its request's content");
        };
        let refused = atomos_error::said(refused.as_ref());
        assert!(
            refused.starts_with("the claim tests:put sends \"missing.json\", and "),
            "{refused}"
        );
    }

    /// The image at `path` given what its record beside it says it needs
    /// -- a member of a cluster's two processors and 2 GiB -- and refused
    /// where its record says nothing of it.
    fn its_record_says_what_it_needs(path: &std::path::Path) {
        let level = atomos_hardware::requirements::Level {
            memory: 2 << 30,
            cores: 2,
            ..atomos_hardware::requirements::Level::default()
        };
        let record = path.with_extension("manifest.json");
        let recorded = crate::slot::tests::a_record_of("image");
        std::fs::write(
            &record,
            atomos_engine::manifest::Manifest {
                requirements: atomos_hardware::requirements::Requirements::new(&level, &level),
                ..recorded.clone()
            }
            .json(),
        )
        .expect("written");
        let needing = super::carried(path).expect("carried");
        assert_eq!(needing.processors.get(), 2);
        assert_eq!(needing.memory.get(), 2048);
        // One that does not say: refused, never taken for none.
        let mut silent: atomos_json::Value =
            atomos_json::from_str(&recorded.json()).expect("a record");
        silent
            .as_object_mut()
            .expect("an object")
            .remove("requirements")
            .expect("its requirements");
        std::fs::write(&record, silent.to_string()).expect("written");
        let refused = super::carried(path).map(drop).expect_err("says nothing");
        assert!(
            atomos_error::said(refused.as_ref()).contains("says nothing of what the image needs"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        std::fs::remove_file(&record).expect("removed");
    }

    /// A record beside the UKI at `path` in `directory` that asks half a
    /// gibibyte more than the system of a UKI of `uki` bytes needs boots the
    /// image in all of it (decision 0099); a record that says no minimum is
    /// of an older build: refused, with what to do, never booted in a figure
    /// guessed for it.
    fn a_record_beside_raises_its_memory_and_one_without_a_minimum_is_refused(
        directory: &std::path::Path,
        path: &std::path::Path,
        (uki, verity): (u64, &atomos_image::verity::Verity),
    ) {
        let system = super::plan::memory(uki, 0).get();
        let mut more = crate::slot::tests::a_record(
            "image",
            crate::slot::tests::RECORDED,
            (&atomos_testkit::uki::stub(), verity),
            Vec::new(),
        );
        let asked = atomos_hardware::requirements::Level {
            memory: (system + 512) << 20,
            ..more.requirements.minimum.clone()
        };
        more.requirements = atomos_hardware::requirements::Requirements::new(&asked, &asked);
        std::fs::write(directory.join("image.manifest.json"), more.json()).expect("written");
        assert_eq!(
            super::carried(path).expect("carried").memory.get(),
            system + 512
        );
        // A record that says no minimum is of an older build: refused, with
        // what to do, never booted in a figure guessed for it.
        std::fs::write(
            directory.join("image.manifest.json"),
            br#"{"version": "20261209t0130z"}"#,
        )
        .expect("written");
        let said = format!("{:#}", super::carried(path).err().expect("refused"));
        assert!(
            said.contains(
                "says nothing of what the image needs of a machine's hardware: build the"
            ),
            "{said}"
        );
    }

    #[test]
    fn an_image_carries_its_claims_networks_world_and_the_disks_of_its_pools() {
        let world = "pool\tdata\t2\t536870912\npool\ttank\t1\t536870912\n";
        let directory = tempfile::tempdir().expect("a directory");
        let (uki_of, verity) = an_image_carrying(directory.path(), "storage:imported/data\n");
        let uki = uki_of(world);
        let path = directory.path().join("image.efi");
        std::fs::write(&path, &uki).expect("written");

        let carried = super::carried(&path).expect("carried");
        assert_eq!(carried.claims, "storage:imported/data\n");
        // As a configuration's test has it: no request to fill in.
        let filled = super::requests::carried(&path, (&path, &path)).expect("carried");
        assert_eq!(filled.claims, carried.claims);
        // No record beside it: the system's memory and one processor.
        assert_eq!(carried.processors, std::num::NonZeroU32::MIN);
        its_record_says_what_it_needs(&path);
        assert_eq!(carried.world, world);
        let members: Vec<(String, u32)> =
            atomos_pools_model::members::read(&super::stand_in::listed(&carried.members))
                .expect("a list")
                .into_iter()
                .map(|listed| (listed.pool, listed.number))
                .collect();
        assert_eq!(
            members,
            [
                ("data".to_owned(), 1),
                ("data".to_owned(), 2),
                ("tank".to_owned(), 1)
            ]
        );
        assert!(carried.mounts.is_empty() && carried.radios.is_empty());
        // The disk it starts from lists the disks the test stands in for
        // its pools.
        let (started, sector) = carried
            .disk(directory.path(), "image", (&path, &uki))
            .expect("written");
        assert_eq!(sector, super::building::SECTOR);
        let read = atomos_image::read::image(&started).expect("read back");
        assert_eq!(read.uki, uki);
        assert_eq!(
            read.members.map(String::from_utf8),
            Some(Ok(super::stand_in::listed(&carried.members)))
        );
        // Its command line names its slot, whose system is read from beside
        // it; and a disk, which carries its own slots, is handed no system
        // beside it (decision 0061).
        // Carried before a record lay beside it: booted in what the system
        // itself needs (decision 0099) -- what a record says is
        // `its_record_says_what_it_needs`'s; held to no floor, and given no
        // NVMe disk.
        assert_eq!(carried.memory, super::plan::memory(uki.len() as u64, 0));
        assert_eq!(carried.nvme, 0);
        assert_eq!(
            carried
                .floored(directory.path(), "image", "image")
                .expect("nothing"),
            None
        );
        a_record_beside_raises_its_memory_and_one_without_a_minimum_is_refused(
            directory.path(),
            &path,
            (uki.len() as u64, &verity),
        );
        assert_eq!(
            carried
                .system
                .as_ref()
                .expect("its system")
                .in_its_slot()
                .held,
            verity
        );
        let disk = super::carried(&started).expect("a disk");
        assert_eq!(disk.image.format, atomos_image::read::Format::Qcow2);
        assert!(disk.system.is_none());
        its_own_members_are_carried_and_listed_once(
            (&carried, &disk, &started),
            directory.path(),
            &uki,
        );
        // And that disk starts the test's UKI from itself as it starts its
        // own: by its systemd-boot, under the version's name.
        let test = atomos_testkit::uki::of_version("20261214t0900z", "the test's UKI");
        let (again, sector) = disk
            .disk(directory.path(), "again", (&started, &test))
            .expect("written");
        assert_eq!(
            sector,
            atomos_image::sector::Size::Bytes512,
            "the disk's own"
        );
        let read = started_over(&again, &started);
        assert!(disk.image.started.is_some(), "started by systemd-boot");
        assert_eq!(read.started, disk.image.started);
        assert_eq!(read.uki, test);
    }

    #[test]
    fn an_image_something_shows_on_the_screen_of_is_started_with_a_display_and_no_other() {
        // Technique: equivalence partitioning -- a world with no screen, a
        // kiosk's, a desktop's. Oracle: docs/boot/testd.md's world, a
        // `screen` line a machine is given a display adapter for, as the
        // acceptance tests start a kiosk and a desktop (VGA).
        use atomos_qemu::machine::Display;
        let directory = tempfile::tempdir().expect("a directory");
        let (uki_of, _) = an_image_carrying(directory.path(), "storage:imported/data\n");
        for (world, display) in [
            ("", Display::None),
            ("screen\tkiosk\n", Display::Vga),
            ("screen\tdesktop\n", Display::Vga),
        ] {
            let path = directory.path().join("image.efi");
            std::fs::write(&path, uki_of(world)).expect("written");
            let carried = super::carried(&path).expect("carried");
            assert_eq!(carried.display, display, "{world:?}");
        }
    }

    /// Verifies: REQ-PLANE-20. Technique: partition. Oracle: specification.
    #[test]
    fn an_image_held_to_a_floor_boots_in_its_memory_with_a_blank_nvme_disk_of_its_bytes() {
        // Q-513: the Management Plane's machine is held to 16 GiB and an
        // NVMe disk of 256 GB, which `updates:hardware` holds it to once it
        // runs; a test boots it on exactly that, and every other machine as
        // before.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let (uki_of, _) = an_image_carrying(at, "storage:imported/data\n");
        let path = at.join("image.efi");
        let uki = uki_of("floor\t17179869184\t256000000000\n");
        std::fs::write(&path, &uki).expect("written");
        let carried = super::carried(&path).expect("carried");
        assert_eq!(carried.memory.get(), 16_384);
        assert_eq!(carried.nvme, 256_000_000_000);
        let super::qemu::Beside {
            stood_in: image_s_stood_in,
            nvme: image,
        } = carried.disks(at, "image", "gw01").expect("made");
        let neighbour = carried.floored(at, "files", "files").expect("made");
        assert_eq!(image, Some(at.join("image.nvme.raw")));
        assert_eq!(neighbour, Some(at.join("files.nvme.raw")));
        for disk in [image, neighbour].into_iter().flatten() {
            let made = std::fs::metadata(&disk).expect("there");
            assert_eq!(made.len(), 256_000_000_000, "{}", disk.display());
        }
        // Never one stood in for a mount or a pool.
        assert_eq!(image_s_stood_in, Vec::<std::path::PathBuf>::new());
        // Where it cannot be made, the file is named.
        let refused = carried
            .floored(&at.join("absent"), "image", "gw01")
            .expect_err("no directory");
        let said = refused.to_string();
        assert!(
            said.starts_with("gw01: making ") && said.contains("absent/image.nvme.raw"),
            "{said}"
        );
        // A floor of memory alone is booted in, and no disk made for it.
        std::fs::write(&path, uki_of("floor\t17179869184\t0\n")).expect("written");
        let memory_alone = super::carried(&path).expect("carried");
        assert_eq!(memory_alone.memory.get(), 16_384);
        assert_eq!(
            memory_alone.floored(at, "alone", "alone").expect("nothing"),
            None
        );
        // Without a floor, the UKI's own; with one that is no number, no
        // world.
        let plain = uki_of("");
        std::fs::write(&path, &plain).expect("written");
        let carried = super::carried(&path).expect("carried");
        assert_eq!(carried.memory, super::plan::memory(plain.len() as u64, 0));
        assert_eq!(
            carried.floored(at, "plain", "plain").expect("nothing"),
            None
        );
        std::fs::write(&path, uki_of("floor\tmuch\t0\n")).expect("written");
        assert!(super::carried(&path).is_err());
    }

    /// What the disk at `start`, an overlay of the disk at `image`, holds.
    pub(super) fn started_over(start: &Path, image: &Path) -> atomos_image::read::Image {
        atomos_image::read::overlay(start, &std::fs::canonicalize(image).expect("there"))
            .expect("read over the image")
    }

    /// A disk as `atomos install` writes one, in `directory` around `uki`:
    /// the member `data:1` on its table under `own`, and its ESP's list
    /// naming it and `data:2` under `elsewhere`, on a disk of its own.
    fn installed(
        directory: &Path,
        uki: &[u8],
        own: atomos_image::gpt::Guid,
        elsewhere: atomos_image::gpt::Guid,
    ) -> std::path::PathBuf {
        use atomos_image::disk::{self, Data, Layout, Transport};
        use atomos_image::gpt::Guid;
        let names = [disk::member("data", 1), disk::member("data", 2)];
        let list = disk::members_list(&[
            (&names[0], own, Transport::Internal),
            (&names[1], elsewhere, Transport::Internal),
        ]);
        let path = directory.join("installed.qcow2");
        let mut file = std::fs::File::create(&path).expect("created");
        disk::write(
            &Layout {
                sector: atomos_image::sector::Size::Bytes512,
                guid: Guid::from_bytes([0x33; 16]),
                esp: Guid::from_bytes([0x44; 16]),
                uki,
                beside: &[atomos_image::fat::File {
                    path: disk::MEMBERS_FILE,
                    contents: list.as_bytes(),
                }],
                system: None,
                data: vec![Data {
                    name: names[0].clone(),
                    bytes: 1 << 20,
                    guid: own,
                }],
                whole: None,
            },
            &mut file,
        )
        .expect("written");
        path
    }

    /// What a disk that lists its pools' members is tested with -- `disk`,
    /// carried from the disk at `path` that `uki` was tested from as
    /// `carried`, and one `atomos install` writes -- whose world says the
    /// pools `data` of two disks and `tank` of one (Q-370): a member it
    /// lists on its own table is the image's and none is stood in for it;
    /// one it lists on another disk -- every one `disk` lists, as a disk
    /// written around a UKI has no partition of a pool -- is stood in as
    /// any other. The disk the machine starts from lists each member once,
    /// which the machine reads (stage 3 at 6004d425: listed twice, no pool
    /// was created). And a list on the disk the machine could not read is
    /// said before anything starts.
    fn its_own_members_are_carried_and_listed_once(
        (carried, disk, path): (&super::Carried, &super::Carried, &Path),
        directory: &Path,
        uki: &[u8],
    ) {
        use atomos_image::gpt::Guid;
        // The members the disk the machine starts from lists, by pool and
        // number, and whether each is under a GUID `listed` gives it.
        let relisted =
            |(carried, image): (&super::Carried, &Path), name: &str, listed: &[[u8; 16]]| {
                let (start, _) = carried
                    .disk(directory, name, (image, uki))
                    .expect("written");
                let list = started_over(&start, image).members.expect("a list");
                let mut read: Vec<(String, u32, bool)> =
                    atomos_pools_model::members::read(std::str::from_utf8(&list).expect("text"))
                        .expect("each member once")
                        .into_iter()
                        .map(|member| {
                            let kept = listed.contains(&member.partition);
                            (member.pool, member.number, kept)
                        })
                        .collect();
                read.sort();
                read
            };
        // The members the test stands in, by pool and number, and their
        // partitions' GUIDs.
        let stood = |carried: &super::Carried| -> (Vec<(String, u32)>, Vec<[u8; 16]>) {
            atomos_pools_model::members::read(&super::stand_in::listed(&carried.members))
                .expect("a list")
                .into_iter()
                .map(|member| ((member.pool, member.number), member.partition))
                .unzip()
        };
        let every = |[first, second, third]: [bool; 3]| {
            vec![
                ("data".to_owned(), 1, first),
                ("data".to_owned(), 2, second),
                ("tank".to_owned(), 1, third),
            ]
        };
        // A disk around a UKI holds no member: all three it lists are stood
        // in again, under GUIDs of their own, none of its lines kept.
        let (_, listed) = stood(carried);
        let (again, drawn) = stood(disk);
        assert_eq!(again.len(), 3);
        assert!(drawn.iter().all(|guid| !listed.contains(guid)));
        assert_eq!(
            relisted((disk, path), "listing-again", &listed),
            every([false; 3])
        );
        assert_eq!(
            relisted((disk, path), "listing-drawn", &drawn),
            every([true; 3])
        );
        // A disk `atomos install` wrote: its own member on its table, and
        // listed with another of the pool's on a disk of its own.
        let (own, elsewhere) = (Guid::from_bytes([0x11; 16]), Guid::from_bytes([0x22; 16]));
        let path = installed(directory, uki, own, elsewhere);
        let installed = super::carried(&path).expect("carried");
        let (stood_in, _) = stood(&installed);
        assert_eq!(stood_in, [("data".to_owned(), 2), ("tank".to_owned(), 1)]);
        assert_eq!(
            relisted((&installed, &path), "installed", &[own.bytes()]),
            every([true, false, false])
        );
        assert_eq!(
            relisted((&installed, &path), "installed-again", &[elsewhere.bytes()]),
            every([false; 3])
        );
        for (name, listed) in [("garbled", b"data:1\n".as_slice()), ("binary", b"\xff\n")] {
            let path = directory.join(format!("{name}.qcow2"));
            atomos_image::disk::write(
                &atomos_image::disk::Layout {
                    sector: atomos_image::sector::Size::Bytes512,
                    guid: Guid::from_bytes([0x33; 16]),
                    esp: Guid::from_bytes([0x44; 16]),
                    uki,
                    beside: &[atomos_image::fat::File {
                        path: atomos_image::disk::MEMBERS_FILE,
                        contents: listed,
                    }],
                    system: None,
                    data: Vec::new(),
                    whole: None,
                },
                &mut std::fs::File::create(&path).expect("created"),
            )
            .expect("written");
            let Err(refused) = super::carried(&path) else {
                panic!("{name}: carried");
            };
            assert!(
                refused
                    .to_string()
                    .contains("the list of its pools' members"),
                "{}",
                atomos_error::said(refused.as_ref())
            );
        }
    }

    #[test]
    fn a_disk_around_a_uki_holds_the_system_its_build_wrote_beside_it_in_slot_a() {
        // Decision 0061: a test boots a UKI from a disk whose slot A holds
        // the system its build wrote beside it, held as its command line says.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("gw.efi");
        let image = vec![7; 3 * atomos_image::verity::BLOCK];
        let written = atomos_image::verity::write(&image, [1; 32]).expect("held");
        let line = format!("quiet {}", written.verity.cmdline());
        std::fs::write(directory.path().join("gw.root.raw"), &image).expect("written");
        std::fs::write(
            directory.path().join("gw.root-verity.raw"),
            &written.partition,
        )
        .expect("written");
        let uki = atomos_testkit::uki::of_version("20261214t0900z", "uki");
        crate::slot::tests::booted_beside(directory.path(), "gw", (&uki, &written.verity));
        let slot = crate::slot::Slot::beside(&path, &line).expect("read");
        let disk =
            super::building::around(directory.path(), "gw", &uki, (b"", slot.in_its_slot()), &[])
                .expect("written");
        let read = atomos_image::read::image(&disk).expect("read");
        assert_eq!(read.uki, uki);
        // The boot loader the firmware has to trust: the one beside the UKI,
        // and for an image the firmware starts itself, none.
        let mut carried = wired("", "", Vec::new());
        assert_eq!(carried.loader(), None);
        carried.system = Some(slot);
        assert_eq!(carried.loader(), Some(b"MZ, systemd-boot".as_slice()));
    }
}
