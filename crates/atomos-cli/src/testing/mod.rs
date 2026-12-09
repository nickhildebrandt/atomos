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

mod disturbing;
mod leaving;
mod plan;
mod qemu;
mod report;
mod stand_in;
mod switch;
mod traffic;

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use atomos_config::expectations::wire::Provider;
use atomos_config::schema::vault::Unlock;
use atomos_config::warnings::{self, Warning};
use atomos_image::read::{self, Format};
use atomos_image::uki::{self, Section};
use atomos_output::{Outcome, Output, Summary};
use secrecy::{ExposeSecret as _, SecretBox};

use self::disturbing::{Disturbance, Disturbed, Machines};
pub(crate) use self::leaving::{LeftOut, Unbroken};
use self::report::{Answer, Broken, BrokenClaim, Claim};
use crate::build::Afterwards;
use crate::{Wanted, Where};

/// A report of a test for something else to read, and the file it is written
/// to (`--report`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Report {
    /// JUnit's XML, which a CI reads.
    Junit(PathBuf),
}

impl std::str::FromStr for Report {
    type Err = String;

    fn from_str(text: &str) -> std::result::Result<Self, String> {
        match text.split_once('=') {
            Some(("junit", file)) if !file.is_empty() => Ok(Self::Junit(PathBuf::from(file))),
            _ => Err(format!(
                "{text:?} is no report: there is one, junit=<file>, JUnit's XML written to that \
                 file"
            )),
        }
    }
}

/// A device's own file, borrowed for the prober to stand on its network as
/// that device (Q-251): `<network>/<name>=<file>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Borrowed {
    network: String,
    name: String,
    file: PathBuf,
}

impl std::str::FromStr for Borrowed {
    type Err = String;

    fn from_str(text: &str) -> std::result::Result<Self, String> {
        text.split_once('=')
            .and_then(|(device, file)| {
                let (network, name) = device.split_once('/')?;
                (!network.is_empty() && !name.is_empty() && !file.is_empty()).then(|| Self {
                    network: network.to_owned(),
                    name: name.to_owned(),
                    file: PathBuf::from(file),
                })
            })
            .ok_or_else(|| {
                format!(
                    "{text:?} is no device's file: <network>/<name>=<file>, the file as wg-quick \
                     reads it -- vpn/camera=camera.conf"
                )
            })
    }
}

/// How much of a file is read to tell a configuration from an image.
pub(crate) const LOOKED_AT: usize = 4096;

/// What the command line said, beyond the image.
#[derive(Clone, Copy)]
pub(crate) struct Asked<'a> {
    /// The image's memory, in mebibytes, where the command line says.
    pub(crate) memory: Option<u64>,
    /// The daemon laid over the image and over the prober.
    pub(crate) testd: Option<&'a PathBuf>,
    /// A report of the test for something else to read.
    pub(crate) report: Option<&'a Report>,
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
    /// What its vault opens with: its own passphrase, which its build had.
    passphrase: Option<SecretBox<str>>,
    /// Whether it is another device of the class under test, which that one
    /// is to be told apart from.
    another: bool,
}

/// The prober's configuration, compiled into this program: the machine at
/// the other end of every wire is the same wherever it is built.
const PROBER: &str = include_str!("prober.atomos.yaml");

/// The slot of the prober's disk: the first, as no card of its is bound to
/// one.
const PROBER_DISK_SLOT: u8 = 0x02;

/// The prober's memory: Debian, nmap, and a namespace per wire.
const PROBER_MEMORY: u64 = 1536;

/// How long the prober has to stand on its wires once started, the image to
/// answer its own claims once started, and the prober to ask the rest once
/// the image is up: each several times what a boot on a busy machine takes.
const STANDING: Duration = Duration::from_mins(5);
const ANSWERING: Duration = Duration::from_mins(10);
const PROBING: Duration = Duration::from_mins(15);

/// How long the image has to break every claim that held, ask it, mend it
/// and ask it again (Q-239): a few seconds each, and half a minute for one
/// whose service takes that to come back.
const BREAKING: Duration = Duration::from_mins(30);

/// What an image carries that a test asks with.
struct Carried {
    image: read::Image,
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
    /// The provider it keeps its domain with, which the prober stands for
    /// (Q-135).
    keeper: Option<atomos_config::expectations::wire::Keeper>,
    /// The SFTP target it backs up to, which the prober stands for (V6).
    backup: Option<atomos_config::expectations::wire::BackedUp>,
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
    wires: Vec<plan::Wire>,
}

impl Carried {
    /// What of the world the test stands up the image depends on, with
    /// `neighbours` beside it: the networks one of them runs are theirs.
    fn world_beside(&self, neighbours: &[Neighbour]) -> plan::World {
        let networks: String = self
            .networks
            .lines()
            .filter(|line| {
                let network = line.split('\t').next().unwrap_or_default();
                !neighbours
                    .iter()
                    .any(|neighbour| runs(&neighbour.carried.networks, network))
            })
            .flat_map(|line| [line, "\n"])
            .collect();
        plan::world(
            &networks,
            &self.wires,
            !self.providers.is_empty(),
            !self.radios.is_empty(),
        )
    }
}

/// The copy of an image's vault a test opens in place of it (Q-170), and
/// what the machine is handed to open it -- and the operator's, open, for a
/// provider's password.
struct Shadow {
    written: String,
    passphrase: SecretBox<str>,
    way: Unlock,
    vault: atomos_vault::Vault,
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
) -> Result<()> {
    let missing = qemu::missing();
    if !missing.is_empty() {
        bail!(
            "this machine cannot start the machines a test needs:\n  {}",
            missing.join("\n  ")
        );
    }
    let path = match place {
        crate::reading::Place::File(path) => path.as_path(),
        crate::reading::Place::Machine { .. } => return built_then_tested(place, asked, output),
    };
    let mut start = Vec::with_capacity(LOOKED_AT);
    std::fs::File::open(path)
        .and_then(|file| file.take(LOOKED_AT as u64).read_to_end(&mut start))
        .with_context(|| format!("reading {}", path.display()))?;
    if a_configuration(&start) {
        return built_then_tested(place, asked, output);
    }
    let carried = carried(path)?;
    let handed = [artefact(carried.image.format)];
    let run = workspace(&crate::cache_root(asked.building.cache)?)?;
    tested(
        (path, &path.display().to_string()),
        &carried,
        &handed,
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

/// One machine built for its test: the place it was built from, where its
/// build is kept, what the build made and the image carries, and what its
/// test is handed of the build's -- the vault beside it, its keys, the
/// instance's root.
struct Built {
    path: PathBuf,
    /// The file it is described in: what its test is called.
    file: PathBuf,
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
    asked: &Asked<'_>,
    output: &Output,
) -> Result<Built> {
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
    let run = workspace(&crate::cache_root(asked.building.cache)?)?;
    let named = run.join("image");
    let made = crate::build::build(
        place,
        &Where {
            output: Some(&named),
            keys: Some(&keys),
            ..asked.building
        },
        crate::Inputs::NOW,
        Wanted::ATest(asked.testd),
        (output, asked.asking),
        Afterwards::Told,
    )?;
    Ok(Built {
        path: path.to_owned(),
        file: place.file().to_owned(),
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
    ) -> Result<()> {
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
            ..*asked
        };
        let path = &self.path;
        let tested = match self.made.first.as_deref() {
            Some(first) => carried(first).and_then(|carried| {
                tested(
                    (first, &self.file.display().to_string()),
                    &carried,
                    &self.made.written,
                    run,
                    asked,
                    output,
                )
            }),
            None => Err(anyhow!(
                "{}: the build wrote no file a machine starts from, so there is nothing to test",
                path.display()
            )),
        };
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
    fn sampled(&self, mut neighbours: Vec<Neighbour>, output: &Output) -> Result<Vec<Neighbour>> {
        let (Some(class), Some(first)) = (&self.made.class, self.made.first.as_deref()) else {
            return Ok(neighbours);
        };
        let own = carried(first)?;
        let unrun: Vec<&str> = own
            .networks
            .lines()
            .filter_map(|line| line.split('\t').next())
            .filter(|network| {
                !neighbours
                    .iter()
                    .any(|neighbour| runs(&neighbour.carried.networks, network))
            })
            .collect();
        if unrun.is_empty() {
            let mut another = self.beside(&format!("{class}-another"))?;
            another.another = true;
            neighbours.push(another);
        } else {
            output.note(&format!(
                "{}: one device of the class is booted, not two: no machine of the project runs \
                 {}, where the test hands the one address it has to whoever asks",
                self.file.display(),
                unrun.join(", ")
            ));
        }
        Ok(neighbours)
    }

    /// It, as another machine of its project boots it beside one under test.
    fn beside(&self, name: &str) -> Result<Neighbour> {
        let first = self.made.first.as_deref().ok_or_else(|| {
            anyhow!(
                "{}: the build wrote no file a machine starts from, so it cannot be booted \
                 beside another",
                self.path.display()
            )
        })?;
        Ok(Neighbour {
            name: name.to_owned(),
            carried: carried(first)?,
            path: first.to_owned(),
            passphrase: self
                .made
                .vault
                .as_ref()
                .map(|(_, passphrase)| SecretBox::new(Box::from(passphrase.expose_secret()))),
            another: false,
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
) -> Result<()> {
    let built = built_for_a_test(place, asked, output)?;
    let neighbours = built.sampled(Vec::new(), output)?;
    built.tested(&built.run, (&neighbours, None), asked, output)
}

/// `atomos test <project>`: every machine of the project built once, then
/// each tested with the others booted beside it on the segments they share
/// (docs/planning/the-project-test-world.md) -- the builds kept until the
/// last test is done, as each is booted again beside the next. With
/// `under_test`, that machine alone is tested, the others built to be booted
/// beside it.
///
/// # Errors
///
/// As [`test()`], for any of them -- each tested whether one before it
/// failed or not, and the first failure said.
pub(crate) fn project(
    places: &[crate::reading::Place],
    under_test: Option<&str>,
    asked: &Asked<'_>,
    output: &Output,
) -> Result<()> {
    let missing = qemu::missing();
    if !missing.is_empty() {
        bail!(
            "this machine cannot start the machines a test needs:\n  {}",
            missing.join("\n  ")
        );
    }
    let mut built = Vec::with_capacity(places.len());
    for place in places {
        let crate::reading::Place::Machine { name, .. } = place else {
            bail!("{} is no machine of a project", place.file().display());
        };
        built.push((name.as_str(), built_for_a_test(place, asked, output)?));
    }
    let mut failed = None;
    for (index, (name, machine)) in built.iter().enumerate() {
        if under_test.is_some_and(|only| only != *name) {
            continue;
        }
        let neighbours = built
            .iter()
            .enumerate()
            .filter(|(other, _)| *other != index)
            .map(|(_, (name, other))| other.beside(name))
            .collect::<Result<Vec<_>>>()?;
        let neighbours = machine.sampled(neighbours, output)?;
        let run = workspace(&crate::cache_root(asked.building.cache)?)?;
        if let Err(error) = machine.tested(&run, (&neighbours, Some(name)), asked, output) {
            output.note(&format!("{name}: {error:#}"));
            failed.get_or_insert(error);
        }
    }
    if let Some(error) = failed {
        return Err(error);
    }
    for (_, done) in &built {
        std::fs::remove_dir_all(&done.run).with_context(|| {
            format!(
                "removing {}, which the test is done with",
                done.run.display()
            )
        })?;
    }
    Ok(())
}

/// `atomos build --test`: the image a build just placed, tested, with every
/// file it placed there (Q-185) -- or, on a machine that cannot start the
/// machines a test needs, built and not tested, which is said.
///
/// # Errors
///
/// As [`test()`], but for what this machine lacks.
pub(crate) fn after_a_build(
    placed: Option<&Path>,
    written: &[&str],
    asked: &Asked<'_>,
    output: &Output,
) -> Result<()> {
    match testable(placed, &qemu::missing()) {
        Ok(path) => tested(
            (path, &path.display().to_string()),
            &carried(path)?,
            written,
            &workspace(&crate::cache_root(asked.building.cache)?)?,
            asked,
            output,
        ),
        Err(untested) => {
            crate::reading::warn(output, &untested);
            Ok(())
        }
    }
}

/// The file a build placed that its test starts, or why there is none to
/// test here: no such file, or what this machine lacks to start one.
fn testable<'a>(placed: Option<&'a Path>, missing: &[String]) -> Result<&'a Path, Warning> {
    let Some(path) = placed else {
        return Err(Warning::new(
            &warnings::NOT_TESTED,
            "the image was built and not tested: the build wrote no file a machine starts from",
        ));
    };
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

/// Boot the image at `path` beside the prober and ask every claim it
/// carries; the files of `written` are there. What both machines said is kept
/// in `run`, which is removed when every claim held. What is tested is called
/// `display`: the image, or the configuration it was built from. Asked to,
/// it is booted once more to break every claim that held (Q-239).
/// Whether the image is booted again to break what it claims (Q-239): as
/// asked -- unless it is an image made for a test already, which is booted
/// as it is and cannot be made into one that breaks: tested without, and
/// said.
fn breaks(asked: &Asked<'_>, carried: &Carried, display: &str, output: &Output) -> bool {
    if asked.breaking && carried.fitted {
        output.note(&format!(
            "{display} is an image made for a test already, which is booted as it is: what it \
             claims is not broken -- test the image as it ships, or its configuration, for that"
        ));
    }
    asked.breaking && !carried.fitted
}

/// Whether the image can be tested as asked: an end of a link between
/// sites claims the link carries, which only the other end booted beside it
/// answers (Q-274) -- tested `alone`, with no machine of its project beside
/// it, it cannot be.
fn can_be_tested(display: &str, carried: &Carried, alone: bool) -> Result<()> {
    if let Some(link) = carried
        .claims
        .lines()
        .find_map(|line| line.strip_prefix("links:carries/"))
        .and_then(|rest| rest.split('\t').next())
        .filter(|_| alone)
    {
        bail!(
            "{display} is an end of the link {link:?}, whose other end only its project's \
             test boots beside it: test the machine as a machine of its project"
        );
    }
    Ok(())
}

fn tested(
    (path, display): (&Path, &str),
    carried: &Carried,
    written: &[&str],
    run: &Path,
    asked: &Asked<'_>,
    output: &Output,
) -> Result<()> {
    let started = std::time::Instant::now();
    let display = display.to_owned();
    can_be_tested(&display, carried, asked.neighbours.is_empty())?;
    let breaking = breaks(asked, carried, &display, output);
    let root = crate::cache_root(asked.building.cache)?;
    let testd = crate::shipped_program(asked.testd, crate::TESTD)?;
    let disturbing = Disturbance::chosen(asked.left_out, carried.world_beside(asked.neighbours));
    let ((left, left_ids), (unbroken, unbroken_ids)) = chosen(asked, carried, &display)?;
    let capture = capturing(carried, &left);
    // The copy of its vault the image opens instead of the operator's, made
    // before anything that takes minutes: its passphrase is asked for.
    let shadow = copied(asked, carried, &display)?;
    let prober = if carried.wires.is_empty() {
        None
    } else {
        Some(prober(&root, asked, &testd, output)?)
    };
    let authority = instance_root(asked.root)?;
    let networks = (carried.tunnels.as_slice(), carried.claims.as_str());
    let devices = devices((asked.building.keys, asked.root), networks, asked.borrowed)?;
    let logins = logins(asked.building.keys)?;
    let clients = postgres_clients(&carried.claims, shadow.as_ref(), &display)?;
    let (provided, backed) = stood_for(carried, shadow.as_ref(), &display)?;
    let boot = Boot {
        path,
        display: &display,
        carried,
        root: &root,
        testd: &testd,
        shadow: shadow.as_ref(),
        prober: prober.as_ref(),
        keys: Beside {
            authority: authority.as_deref(),
            devices: devices.as_deref(),
            logins: logins.as_deref(),
            clients: clients.as_deref(),
            provider: provided.as_ref(),
            backed: backed.as_ref(),
            left_out: (!left_ids.is_empty()).then_some(left_ids.as_str()),
            unbroken: (!unbroken_ids.is_empty()).then_some(unbroken_ids.as_str()),
            ..Beside::default()
        },
        unbroken: &unbroken,
        memory: asked.memory,
        disturbing: &disturbing,
        capture,
        neighbours: asked.neighbours,
        found: asked.found,
    };

    let (image_said, prober_said, disturbed) =
        boot.booted(run, false, |image, prober, providers| {
            asked_by_both(
                output,
                (&display, &disturbing, &left),
                carried,
                run,
                (image, prober),
                providers,
            )
        })?;
    let said = (image_said.as_str(), prober_said.as_str());
    let here = answered_here(carried, run, capture)?;
    let claims = report::answers(&carried.claims, said, written, (&left, &here));
    let failed = claims
        .iter()
        .filter(|claim| matches!(claim.answer, Answer::Failed(_)))
        .count();
    output.summary(&summary(&display, plan::networks(&carried.wires), &claims));
    // Whether every claim held or not: a CI reads it either way.
    if let Some(Report::Junit(file)) = asked.report {
        whole(file, &report::junit(&display, &claims, started.elapsed()))
            .with_context(|| format!("writing the JUnit report to {}", file.display()))?;
    }
    if prober_doubts_itself(&prober_said) {
        crate::reading::warn(
            output,
            &Warning::new(
                &warnings::PROBER_DOUBTS_ITSELF,
                format!(
                    "the prober's claims about itself did not all hold, so what it answered may \
                     be wrong too: what it said is in {}",
                    run.join("prober.serial.log").display()
                ),
            ),
        );
    }
    if failed > 0 {
        bail!(
            "{failed} of {} claims about {display} do not hold; what both machines said is \
             kept in {}",
            claims.len(),
            run.display()
        );
    }
    came_back(output, &display, &disturbed, run)?;
    if breaking {
        broke(output, &boot, run, &prober_said)?;
    }
    std::fs::remove_dir_all(run)
        .with_context(|| format!("removing {}, which the test is done with", run.display()))
}

/// The claim the run answers itself, of what crossed the wires (round 14's
/// security scan): neither daemon sees them.
const WIRES: &str = "traffic:encrypted";

/// Whether the run keeps every frame of the image's cards, in its first
/// boot: where the image claims what crosses them is encrypted, the claim is
/// not left out, and there are wires.
fn capturing(carried: &Carried, left: &BTreeMap<String, String>) -> bool {
    !carried.wires.is_empty()
        && !left.contains_key(WIRES)
        && carried
            .claims
            .lines()
            .any(|line| line.split('\t').next() == Some(WIRES))
}

/// What the run answers itself: what crossed the wires, from the captures
/// in `run` of the image's cards -- held where the machine said nothing in
/// the clear it should not have, else what it said.
fn answered_here(
    carried: &Carried,
    run: &Path,
    captured: bool,
) -> Result<BTreeMap<String, Answer>> {
    if !captured {
        return Ok(BTreeMap::new());
    }
    let mut machine = Vec::with_capacity(carried.wires.len());
    let mut captured = traffic::Capture::default();
    for (index, wire) in carried.wires.iter().enumerate() {
        machine.push(traffic::hardware(&wire.card).map_err(|why| anyhow!(why))?);
        let file = run.join(format!("card{index}.pcap"));
        let capture =
            std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
        traffic::read(&capture, &mut captured)
            .map_err(|why| anyhow!("{}: {why}", file.display()))?;
    }
    let found = traffic::findings(&captured, &machine);
    let answer = if found.is_empty() {
        Answer::Held
    } else {
        Answer::Failed(found.join("; "))
    };
    Ok(BTreeMap::from([(WIRES.to_owned(), answer)]))
}

/// The claims the run leaves out and the ones it does not break, each as
/// [`left_out`] answers.
type Chosen = (BTreeMap<String, String>, String);

/// What `asked` leaves out of what `carried` claims, and what it leaves
/// unbroken (measurement 0073), each as [`left_out`] answers.
fn chosen(asked: &Asked<'_>, carried: &Carried, display: &str) -> Result<(Chosen, Chosen)> {
    let unbroken = leaving::unbroken_claims(asked.unbroken, &carried.claims)
        .map_err(|why| anyhow!("{display}: {why}"))?;
    let ids = lines_of(unbroken.keys());
    Ok((left_out(asked.left_out, carried, display)?, (unbroken, ids)))
}

/// The claims `left_out` leaves out of what `carried` claims (Q-187), and
/// those about a mount no disk is stood in for (M3.24), each by its id with
/// why -- which the report says -- and their ids, a line each, as both
/// machines are handed them, which do not ask them.
fn left_out(
    left_out: &[LeftOut],
    carried: &Carried,
    display: &str,
) -> Result<(BTreeMap<String, String>, String)> {
    let mut left = leaving::left_claims(left_out, &carried.claims)
        .map_err(|why| anyhow!("{display}: {why}"))?;
    left.extend(stand_in::unasked(&carried.mounts, &carried.claims));
    let ids = lines_of(left.keys());
    Ok((left, ids))
}

/// Ids, a line each, as a machine is handed them.
fn lines_of<'a>(ids: impl Iterator<Item = &'a String>) -> String {
    ids.fold(String::new(), |mut lines, id| {
        lines.push_str(id);
        lines.push('\n');
        lines
    })
}

/// The breaking run (Q-239): the image booted once more, each claim that held
/// broken, asked, mended and asked again; a failure where one held while
/// broken or did not hold again.
fn broke(output: &Output, boot: &Boot<'_>, run: &Path, first: &str) -> Result<()> {
    let display = boot.display;
    let at = run.join("broken");
    std::fs::create_dir_all(&at).with_context(|| format!("creating {}", at.display()))?;
    let said = boot.booted(&at, true, |image, prober, _| {
        broken_by(
            output,
            (display, first),
            (boot.carried, boot.unbroken),
            &at,
            image,
            prober,
        )
    })?;
    let broken = report::every_broken(&said);
    output.summary(&broken_summary(display, &broken));
    let wrong = broken
        .iter()
        .filter(|claim| matches!(claim.broken, Broken::Held(_) | Broken::Unmended(_)))
        .count();
    if wrong > 0 {
        bail!(
            "{wrong} of the claims about {display} that held were not shown able to fail; what \
             both machines said is kept in {}",
            run.display()
        );
    }
    Ok(())
}

/// What was done to the machine, said; and a failure where it did not come
/// back whole from all of it.
fn came_back(output: &Output, display: &str, disturbed: &[Disturbed], run: &Path) -> Result<()> {
    if disturbed.is_empty() {
        return Ok(());
    }
    output.summary(&disturbing::summary(display, disturbed));
    let lost = disturbed.iter().filter(|done| !done.recovered()).count();
    if lost > 0 {
        bail!(
            "{display} did not come back whole from {lost} of what was done to it; what both \
             machines said is kept in {}",
            run.display()
        );
    }
    Ok(())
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
    /// The certificates of the machine's PostgreSQL's clients, which it
    /// connects as (Q-264).
    clients: Option<&'a str>,
    provider: Option<&'a atomos_engine::world::Provided>,
    /// The SFTP target the machine backs up to, which the prober stands for
    /// (V6).
    backed: Option<&'a atomos_engine::world::Backed>,
    /// The claims the run leaves out, an id a line -- handed to both
    /// machines.
    left_out: Option<&'a str>,
    /// The claims the breaking run does not break, an id a line.
    unbroken: Option<&'a str>,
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

/// The keys the build made the accounts it lets in over SSH, from the keys
/// directory `keys` (Q-159): an account and its private half a line, the key
/// escaped as a claim's field is. None where it holds none.
fn logins(keys: Option<&PathBuf>) -> Result<Option<String>> {
    let Some(entries) = keys.and_then(|keys| std::fs::read_dir(keys).ok()) else {
        return Ok(None);
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.context("reading the keys directory")?;
        let name = entry.file_name().to_string_lossy().into_owned();
        // The private half: the public one beside it is `.pub`.
        let public = entry
            .path()
            .extension()
            .is_some_and(|ending| ending == "pub");
        if let Some(account) = name
            .strip_prefix("ssh-")
            .filter(|account| !account.is_empty() && !public)
        {
            let key = std::fs::read_to_string(entry.path())
                .with_context(|| format!("reading {}", entry.path().display()))?;
            found.push(format!(
                "{account}\t{}\n",
                atomos_config::expectations::wire::escape(&key)
            ));
        }
    }
    found.sort();
    Ok((!found.is_empty()).then(|| found.concat()))
}

/// A certificate for each client of the machine's PostgreSQL its claims
/// connect as (Q-264), issued as `atomos vault postgres` issues one -- by the
/// clients' authority, derived from the root in the test's copy of the
/// vault -- for a day: a client and its certificate and key a line, each
/// escaped as a claim's field is. None where no claim connects as one.
///
/// # Errors
///
/// A claim that connects as a client, where the test opens no copy of the
/// vault or it holds no internal CA, or the certificate cannot be issued.
fn postgres_clients(
    claims: &str,
    shadow: Option<&Shadow>,
    display: &str,
) -> Result<Option<String>> {
    use std::fmt::Write as _;

    use atomos_config::expectations::wire::escape;
    use atomos_vault::authority::{ENTRY, Root};

    let mut roles: Vec<&str> = claims
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            (fields.get(3) == Some(&"postgres-connects"))
                .then(|| fields.get(8).copied())
                .flatten()
        })
        .collect();
    roles.sort_unstable();
    roles.dedup();
    if roles.is_empty() {
        return Ok(None);
    }
    let Some(shadow) = shadow else {
        bail!(
            "{display}'s PostgreSQL is reached by its clients with certificates of the internal \
             CA in a vault the test does not open: one a TPM opens, or an image fitted for a \
             test already"
        );
    };
    let entry = shadow
        .vault
        .get(ENTRY)
        .map_err(|_| anyhow!("{display}: the test's copy of its vault holds no internal CA"))?;
    let root = Root::read(entry.expose_secret())?;
    let now = std::time::SystemTime::now();
    let authority = root.postgres_clients(now)?;
    let mut lines = String::new();
    for role in roles {
        let issued = authority.client(role, 1, now)?;
        let _ = writeln!(
            lines,
            "{role}\t{}\t{}",
            escape(issued.certificate()),
            escape(issued.key().expose_secret())
        );
    }
    Ok(Some(lines))
}

/// The provider `keeper` names, as the prober stands for it, with the
/// secret the test's copy of the image's vault holds for the machine.
fn provided(
    keeper: &atomos_config::expectations::wire::Keeper,
    shadow: Option<&Shadow>,
    display: &str,
) -> Result<atomos_engine::world::Provided> {
    let Some(shadow) = shadow else {
        bail!(
            "{display} keeps {} with a provider whose secret is in a vault the test does not \
             open: one a TPM opens, or an image fitted for a test already",
            keeper.domain
        );
    };
    let secret = shadow.vault.get(&keeper.entry).with_context(|| {
        format!(
            "the secret {} is kept with, {:?} in the vault",
            keeper.domain, keeper.entry
        )
    })?;
    Ok(atomos_engine::world::provided(
        keeper,
        secret.expose_secret(),
    )?)
}

/// What of the world the prober stands for with a secret of the test's copy
/// of the vault's: the provider the domain is kept with, and the SFTP target
/// the machine backs up to.
fn stood_for(
    carried: &Carried,
    shadow: Option<&Shadow>,
    display: &str,
) -> Result<(
    Option<atomos_engine::world::Provided>,
    Option<atomos_engine::world::Backed>,
)> {
    let provided = carried
        .keeper
        .as_ref()
        .map(|keeper| provided(keeper, shadow, display))
        .transpose()?;
    let backed = carried
        .backup
        .as_ref()
        .map(|backup| backed(backup, shadow, display))
        .transpose()?;
    Ok((provided, backed))
}

/// The target `backup` names, as the prober stands for it, with the key the
/// test's copy of the image's vault holds for the machine (V6).
fn backed(
    backup: &atomos_config::expectations::wire::BackedUp,
    shadow: Option<&Shadow>,
    display: &str,
) -> Result<atomos_engine::world::Backed> {
    let Some(shadow) = shadow else {
        bail!(
            "{display} backs up to {} with a key in a vault the test does not open: one a TPM \
             opens, or an image fitted for a test already",
            backup.to
        );
    };
    let key = shadow.vault.get(&backup.key).with_context(|| {
        format!(
            "the key {display} backs up to {} with, {:?} in the vault",
            backup.to, backup.key
        )
    })?;
    Ok(atomos_engine::world::backed(backup, key.expose_secret())?)
}

/// The passphrase of each WLAN the image joins, as the test's copy of its
/// vault holds it: what the access point the test stands for lets in with.
fn aired(carried: &Carried, shadow: Option<&Shadow>) -> Result<Vec<SecretBox<str>>> {
    carried
        .radios
        .iter()
        .map(|aerial| {
            let radio = &aerial.radio;
            let shadow = shadow.ok_or_else(|| {
                anyhow!(
                    "the WLAN {} is joined with a passphrase from a vault the test does not \
                     open",
                    radio.network
                )
            })?;
            let secret = shadow.vault.get(&radio.entry).with_context(|| {
                format!(
                    "the passphrase of the WLAN {}, {:?} in the vault",
                    radio.network, radio.entry
                )
            })?;
            let text = std::str::from_utf8(secret.expose_secret()).map_err(|_| {
                anyhow!(
                    "the passphrase of the WLAN {}, {:?} in the vault, is not text",
                    radio.network,
                    radio.entry
                )
            })?;
            Ok(SecretBox::new(Box::from(text)))
        })
        .collect()
}

/// What a boot of the image is made from: the image and what it carries,
/// the daemon laid over it, the copy of its vault it opens, and the prober.
struct Boot<'a> {
    path: &'a Path,
    display: &'a str,
    carried: &'a Carried,
    root: &'a Path,
    testd: &'a [u8],
    shadow: Option<&'a Shadow>,
    /// The prober's disk, and the UKI it is started from.
    prober: Option<&'a (PathBuf, Vec<u8>)>,
    /// What the prober is handed from the keys directory.
    keys: Beside<'a>,
    memory: Option<u64>,
    /// What is done to the machine once every claim held, in the first boot.
    disturbing: &'a [Disturbance],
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
}

/// The image's wires a switch joins, each by its index: its card's network
/// there, and the prober's.
type Overrides = BTreeMap<usize, (String, String)>;

/// What the image's wires are, other than a wire to the prober: a provider
/// in front of one it dials, a switch where another machine shares it.
struct Wiring<'a> {
    providers: &'a [(usize, atomos_pppoe::Concentrator)],
    overrides: &'a Overrides,
    /// The prober's cards beyond the image's wires: the world behind a
    /// neighbour.
    beyond: &'a [qemu::Card],
}

/// What the project's other machines are beside the image under test: the
/// switch on each segment one of them is on, what the image's and the
/// prober's cards are on there, each neighbour's wires and cards, and the
/// networks one of them runs that the image joins.
#[derive(Default)]
struct Besides {
    switches: Vec<switch::Switch>,
    overrides: Overrides,
    wires: Vec<Vec<plan::Wire>>,
    cards: Vec<Vec<qemu::Card>>,
    provided: String,
    /// The prober's cards on a neighbour's way out, where it stands as the
    /// world behind that machine as it does behind one tested alone.
    world_cards: Vec<qemu::Card>,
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

/// What of the neighbours' worlds, `theirs`, the world the prober stands
/// for answers beside the image's own, `own`: their resolvers, clocks and
/// pages, and the router a fixed public address leaves through, where the
/// world stands on it (Q-275) -- a line each, none twice and none the
/// image's world has -- and the names of their clocks and their pages'
/// hosts, which the world's certificate is for.
fn beside_worlds<'a>(own: &str, theirs: impl Iterator<Item = &'a str>) -> (String, Vec<String>) {
    use std::fmt::Write as _;
    let (mut world, mut certified) = (String::new(), Vec::new());
    for line in theirs.flat_map(str::lines).filter(|line| {
        ["resolver\t", "clock\t", "page\t", "gateway\t"]
            .iter()
            .any(|kind| line.starts_with(kind))
            && !own.lines().any(|owned| owned == *line)
    }) {
        if !world.lines().any(|seen| seen == line) {
            let _ = writeln!(world, "{line}");
        }
        let server = line
            .strip_prefix("clock\t")
            .or_else(|| line.strip_prefix("page\t")?.split('\t').next());
        if let Some(server) = server
            && !certified.iter().any(|seen: &String| seen == server)
        {
            certified.push(server.to_owned());
        }
    }
    (world, certified)
}

/// A neighbour's way out: its line in the networks its image carries,
/// where it joins `network` by DHCP -- or at a fixed address, beside the
/// router its world names (Q-275) -- and the internet is behind the network
/// (Q-330): what the prober stands as the world on. Not a session it dials,
/// whose provider the test does not stand for beside it.
fn way_out<'a>(networks: &'a str, network: &str) -> Option<&'a str> {
    networks.lines().find(|line| {
        let fields: Vec<&str> = line.split('\t').collect();
        matches!(
            fields[..],
            [name, "consumer", address, _, "exposed" | "outbound", ..]
                if name == network && address != "pppoe"
        )
    })
}

/// Whether the networks a machine's image carries say it runs `network`.
fn runs(networks: &str, network: &str) -> bool {
    networks.lines().any(|line| {
        let mut fields = line.split('\t');
        fields.next() == Some(network) && fields.next() == Some("provider")
    })
}

impl Boot<'_> {
    /// The project's other machines beside the image, on the segments they
    /// share with it -- each a switch, every card on one -- and on theirs.
    fn beside_it(
        &self,
        at: &Path,
        providers: &[(usize, atomos_pppoe::Concentrator)],
    ) -> Result<Besides> {
        use std::fmt::Write as _;
        let carried = self.carried;
        if self.neighbours.is_empty() {
            return Ok(Besides::default());
        }
        let mut taken: Vec<String> = carried
            .wires
            .iter()
            .flat_map(|wire| [wire.card.clone(), wire.prober.clone()])
            .collect();
        let mut all: Vec<(&str, Vec<plan::Wire>)> = vec![(
            self.found.named.unwrap_or(self.display),
            carried.wires.clone(),
        )];
        for neighbour in self.neighbours {
            let bindings = atomos_config::expectations::wire::bindings(&neighbour.carried.networks)
                .map_err(|why| anyhow!("{}: its networks, {why}", neighbour.name))?;
            let wires = plan::wires_beside(&bindings, &mut taken)
                .map_err(|why| anyhow!("{}: {why}", neighbour.name))?;
            all.push((neighbour.name.as_str(), wires));
        }
        let segments = plan::segments(&all, &mut taken).map_err(|why| anyhow!(why))?;
        let mut cards: Vec<Vec<Option<qemu::Card>>> = all[1..]
            .iter()
            .map(|(_, wires)| vec![None; wires.len()])
            .collect();
        let mut besides = Besides::default();
        for segment in &segments {
            if segment.ports.iter().all(|(machine, _)| *machine == 0) {
                continue;
            }
            let image = segment
                .ports
                .iter()
                .find(|(machine, _)| *machine == 0)
                .map(|(_, wire)| *wire);
            // A neighbour's way out the image is not on: the world behind it.
            let world = image.is_none().then(|| self.way_out_on(segment)).flatten();
            if let Some(wire) = image
                && providers.iter().any(|(on, _)| *on == wire)
            {
                bail!(
                    "{}: {} is dialed through a provider the test stands in front of, and \
                     another machine of the project is on it, which the test does not boot \
                     beside a provider yet",
                    self.display,
                    segment.name
                );
            }
            let prober = segment.ports.len();
            let stood_on = image.is_some() || world.is_some();
            let switch = switch::Switch::start(at, &segment.name, prober + usize::from(stood_on))
                .with_context(|| format!("starting the switch on {}", segment.name))?;
            if let Some(line) = world {
                let _ = writeln!(besides.world_networks, "{line}");
                let _ = writeln!(
                    besides.world_wires,
                    "{}\t{}\tuntagged",
                    segment.name, segment.prober
                );
                besides.world_cards.push(qemu::Card {
                    address: segment.prober.clone(),
                    slot: None,
                    network: switch.netdev(prober).to_owned(),
                    dump: None,
                });
            }
            for (port, (machine, wire)) in segment.ports.iter().enumerate() {
                if *machine == 0 {
                    besides.overrides.insert(
                        *wire,
                        (
                            switch.netdev(port).to_owned(),
                            switch.netdev(prober).to_owned(),
                        ),
                    );
                    continue;
                }
                let on = &all[*machine].1[*wire];
                cards[machine - 1][*wire] = Some(qemu::Card {
                    address: on.card.clone(),
                    slot: match on.placed {
                        plan::Placed::Slot(slot) => Some(slot),
                        plan::Placed::Anywhere => None,
                    },
                    network: switch.netdev(port).to_owned(),
                    dump: None,
                });
            }
            besides.switches.push(switch);
        }
        besides.cards = cards
            .into_iter()
            .map(|cards| cards.into_iter().flatten().collect())
            .collect();
        besides.provided = self.provided(&all);
        besides.wires = all.into_iter().skip(1).map(|(_, wires)| wires).collect();
        (besides.world, besides.certified) = self.worlds();
        Ok(besides)
    }

    /// A neighbour's way out on `segment`, which the image is not on: where
    /// the prober stands as the world behind it, the neighbour's line of it.
    fn way_out_on(&self, segment: &plan::Segment) -> Option<&str> {
        segment.ports.iter().find_map(|(machine, _)| {
            way_out(
                &self.neighbours[machine - 1].carried.networks,
                &segment.name,
            )
        })
    }

    /// The networks the image joins that a neighbour runs, each with the
    /// image's name -- or, for a class's device, whose name it makes at boot,
    /// its card on the wire, and another device's of its class beside it --
    /// as the prober is handed them. `all` is every machine's wires, the
    /// image's first and the neighbours' in their order.
    fn provided(&self, all: &[(&str, Vec<plan::Wire>)]) -> String {
        use std::fmt::Write as _;
        let named = self.found.named.unwrap_or(self.display);
        let another = self
            .neighbours
            .iter()
            .position(|neighbour| neighbour.another)
            .and_then(|index| all.get(index + 1));
        let mut provided = String::new();
        for wire in &self.carried.wires {
            let found_by = if self.found.class { &wire.card } else { named };
            for (network, _) in &wire.carries {
                if !self
                    .neighbours
                    .iter()
                    .any(|neighbour| runs(&neighbour.carried.networks, network))
                {
                    continue;
                }
                let _ = write!(provided, "{network}\t{found_by}");
                // The other device's card on the same network.
                if let Some(card) = another.and_then(|(_, wires)| {
                    wires
                        .iter()
                        .find(|wire| wire.carries.iter().any(|(on, _)| on == network))
                        .map(|wire| &wire.card)
                }) {
                    let _ = write!(provided, "\t{card}");
                }
                provided.push('\n');
            }
        }
        provided
    }

    /// What the world the prober stands for answers beside the image's own:
    /// the neighbours' resolvers, clocks and pages, a line each, and the
    /// names of their clocks and their pages' hosts.
    fn worlds(&self) -> (String, Vec<String>) {
        beside_worlds(
            &self.carried.world,
            self.neighbours
                .iter()
                .map(|neighbour| neighbour.carried.world.as_str()),
        )
    }

    /// The image made from the one that ships for a test: with the copy of
    /// its vault, the access points of the WLANs it joins, and whether it
    /// breaks what it claims.
    fn made(&self, shadow: Option<&Shadow>, breaking: bool) -> Result<Vec<u8>> {
        let carried = self.carried;
        let passphrases = aired(carried, shadow)?;
        let aired: Vec<atomos_engine::deliver::Aired<'_>> = carried
            .radios
            .iter()
            .zip(&passphrases)
            .map(|(aerial, passphrase)| atomos_engine::deliver::Aired {
                network: &aerial.radio.network,
                port: Some(&aerial.port),
                ssid: &aerial.radio.ssid,
                passphrase: passphrase.expose_secret(),
                wire: &aerial.wire,
            })
            .collect();
        atomos_engine::deliver::tested(
            &carried.image.uki,
            self.testd,
            atomos_engine::deliver::TestParts {
                shadow: shadow.map(|shadow| shadow.written.as_str()),
                breaking,
                // The long run's: on the virtual clock, its periods short
                // (Q-266).
                short: qemu::Clock::under_test() == qemu::Clock::Virtual,
                aired: &aired,
            },
        )
        .context("making the image a test boots")
    }

    /// Boot the image -- made for a test, or one that breaks what it claims
    /// once it has answered -- beside the prober and the providers it dials,
    /// their files in `at`, and wait for them as `waited` does, which is
    /// handed the providers with the networks they are in front of.
    fn booted<T>(
        &self,
        at: &Path,
        breaking: bool,
        waited: impl FnOnce(
            &qemu::Machine<'_>,
            Option<&qemu::Machine<'_>>,
            &[(&str, &atomos_pppoe::Concentrator)],
        ) -> Result<T>,
    ) -> Result<T> {
        let carried = self.carried;
        // An image that ships is tested as the image made from it for a test:
        // its root, its kernel, everything it carries, with the daemon laid
        // over it (Q-184) -- and the copy of its vault, which is the run's
        // own and so is not kept, as an image that breaks what it claims is
        // not. One fitted for a test already is booted as it is.
        let fitted = match (carried.fitted, self.shadow, breaking) {
            (true, _, _) => None,
            (false, None, false) => Some(fitted_for_a_test(
                self.root,
                &carried.image.uki,
                self.testd,
            )?),
            (false, shadow, breaking) => Some(self.made(shadow, breaking)?),
        };
        // The test image's UKI, wrapped in a disk of its own -- and, for an
        // image that is a disk, that disk beside it, with its pools.
        let (disk, started_from) = match (carried.image.format, &fitted) {
            (Format::Uki, Some(fitted)) => (around(at, "image", fitted)?, None),
            (Format::Uki, None) => (around(at, "image", &carried.image.uki)?, None),
            (_, Some(fitted)) => (self.path.to_owned(), Some(around(at, "image", fitted)?)),
            (_, None) => (self.path.to_owned(), None),
        };
        // And the prober the same way: its disk, beside the one around its
        // test image's UKI.
        let prober = self
            .prober
            .map(|(disk, fitted)| Ok::<_, anyhow::Error>((disk, around(at, "prober", fitted)?)))
            .transpose()?;
        let credential = at.join("vault.credential");
        let opened = self
            .shadow
            .map(|shadow| opened(shadow, &credential))
            .transpose()?;
        // A provider in front of every network the image dials, the prober
        // beyond it (Q-157).
        let providers = providers(carried, self.shadow, at)
            .with_context(|| format!("{}: the providers it dials", self.display))?;
        // The project's other machines beside it, started before it so that
        // the networks they run are there when it comes up.
        let besides = self.beside_it(at, &providers)?;
        let mut keys = self.keys;
        keys.provided = (!besides.provided.is_empty()).then_some(besides.provided.as_str());
        keys.besides = Some(&besides);
        keys.unasked = breaking;
        let neighbours = self.neighbours_started(at, &besides)?;
        // On a run that breaks what the image claims, each machine has a line
        // to its daemon, which takes turns on it: the image breaking a claim,
        // the prober asking it (docs/boot/testd.md, "Asked on its line"). And
        // on one that disturbs it, the image is told on its line to answer
        // again, or to reboot.
        // The claims left out, as a system credential of the image's, which
        // its daemon reads before it asks anything.
        let credentials = self
            .keys
            .left_out
            .map(|left| {
                let file = at.join("left-out.credential");
                std::fs::write(
                    &file,
                    format!("io.systemd.credential:atomos.left-out={left}"),
                )
                .with_context(|| format!("writing {}", file.display()))
                .map(|()| vec![file])
            })
            .transpose()?
            .unwrap_or_default();
        let (mut image, prober) = machines(
            carried,
            at,
            (&disk, started_from.as_deref(), opened, credentials),
            prober.as_ref().map(|(disk, started_from)| {
                (
                    disk.as_path(),
                    started_from.as_path(),
                    carried.claims.as_str(),
                    keys,
                )
            }),
            (
                Wiring {
                    providers: &providers,
                    overrides: &besides.overrides,
                    beyond: &besides.world_cards,
                },
                self.memory,
                breaking || !self.disturbing.is_empty(),
                self.capture && !breaking,
            ),
        )
        .map_err(|why| anyhow!("{}: {why}", self.display))?;
        image.stood_in = stand_in::made(at, &carried.mounts)
            .with_context(|| format!("{}: the file systems it mounts", self.display))?;
        let dialed: Vec<(&str, &atomos_pppoe::Concentrator)> = carried
            .providers
            .iter()
            .zip(&providers)
            .map(|(provider, (_, concentrator))| (provider.network.as_str(), concentrator))
            .collect();
        let waited = waited(&image, prober.as_ref(), &dialed);
        // The neighbours down, and the switches between them with them.
        drop(neighbours);
        drop(besides);
        // What each provider saw, beside what both machines said: why a
        // session did not come up is the provider's to say.
        for (index, (_, provider)) in providers.iter().enumerate() {
            let _ = std::fs::write(
                at.join(format!("provider{index}.log")),
                provider.seen().join("\n"),
            );
        }
        waited
    }
}

impl Boot<'_> {
    /// Each of the project's other machines, started on its cards: as it was
    /// built, its vault opened by its own passphrase, where it opens one.
    fn neighbours_started(&self, at: &Path, besides: &Besides) -> Result<Vec<qemu::Running>> {
        let mut running = Vec::with_capacity(self.neighbours.len());
        for ((neighbour, wires), cards) in self
            .neighbours
            .iter()
            .zip(&besides.wires)
            .zip(&besides.cards)
        {
            let carried = &neighbour.carried;
            // As its own test boots it: made for a test, which trusts the
            // world the prober signs and certifies -- a router as it ships
            // refuses every name of that world, and its desk gets none.
            let fitted = if carried.fitted {
                carried.image.uki.clone()
            } else {
                fitted_for_a_test(self.root, &carried.image.uki, self.testd)?
            };
            let disk_slot = plan::disk_slot(wires).map_err(|why| anyhow!(why))?;
            let (disk, started_from) = match carried.image.format {
                Format::Uki => (around(at, &neighbour.name, &fitted)?, None),
                _ => (
                    neighbour.path.clone(),
                    Some((
                        around(at, &neighbour.name, &fitted)?,
                        plan::start_slot(wires, disk_slot).map_err(|why| anyhow!(why))?,
                    )),
                ),
            };
            let credential = at.join(format!("{}.vault.credential", neighbour.name));
            let vault = match (carried.vault, &neighbour.passphrase) {
                (Some(Unlock::Hypervisor), Some(passphrase)) => {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&credential)
                        .with_context(|| format!("creating {}", credential.display()))?;
                    std::io::Write::write_all(
                        &mut file,
                        format!(
                            "io.systemd.credential:atomos.vault={}",
                            passphrase.expose_secret()
                        )
                        .as_bytes(),
                    )
                    .with_context(|| format!("writing {}", credential.display()))?;
                    Some(qemu::Opened::Credential(&credential))
                }
                (Some(_), Some(passphrase)) => Some(qemu::Opened::Typed(passphrase)),
                (Some(_), None) => bail!(
                    "{} opens its vault at boot, and nothing beside it has its passphrase",
                    neighbour.name
                ),
                (None, _) => None,
            };
            let machine = qemu::Machine {
                name: &neighbour.name,
                disk: &disk,
                format: qemu_format(carried.image.format),
                disk_slot,
                memory: plan::memory(carried.image.uki.len() as u64),
                clock: qemu::Clock::under_test(),
                cards: cards.clone(),
                handed: Vec::new(),
                started_from: started_from
                    .as_ref()
                    .map(|(disk, slot)| qemu::Start { disk, slot: *slot }),
                vault,
                credentials: Vec::new(),
                stood_in: Vec::new(),
                asked: None,
            };
            running.push(
                machine
                    .start(at)
                    .with_context(|| format!("starting {} beside it", neighbour.name))?,
            );
        }
        Ok(running)
    }
}

/// The instance's root, as `atomos vault ca` keeps it in the keys directory
/// `keys` -- what the operator gives the devices, and what the prober asks a
/// site of the internal CA's by (Q-198). None where there is no directory
/// or no root in it: what is asked by it is then not asked, and said so.
fn instance_root(keys: Option<&Path>) -> Result<Option<String>> {
    let Some(file) = keys.map(|keys| keys.join(crate::vault::CA_ROOT_FILE)) else {
        return Ok(None);
    };
    match std::fs::read_to_string(&file) {
        Ok(root) => Ok(Some(root)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", file.display())),
    }
}

/// What the test's own device is called, on a network it stands on as one
/// (Q-251).
const THE_TESTS: &str = "atomos-test";

/// The devices the prober joins as (Q-159), a line for each: its network,
/// its name, its address, its private half, the machine's public half, the
/// port and what goes through the tunnel. Those `borrowed` first, each a
/// device of a network of `tunnels` whose key is the one the image's
/// `claims` say it lets in (Q-251); then those whose files the build wrote
/// into the keys directory `keys` (Q-158); and, on each network of `tunnels`
/// none of them is on, the test's own device (Q-251), where the directory
/// -- or, for a machine of a project, the project's keys beside it, `shared`
/// -- holds the machine's public half for it and the build set an address
/// aside. None where there are none: what only a device asks is then not
/// asked, and said so.
///
/// # Errors
///
/// A borrowed file that cannot be read or is none, of a device the image does
/// not let in by that key -- which it would then not get in with -- or a file
/// in the directory the build would not have written.
fn devices(
    (keys, shared): (Option<&PathBuf>, Option<&Path>),
    (tunnels, claims): (&[atomos_config::expectations::wire::Tunnel], &str),
    borrowed: &[Borrowed],
) -> Result<Option<String>> {
    use std::fmt::Write as _;

    let mut lines = String::new();
    let mut joined = std::collections::BTreeSet::new();
    for device in borrowed {
        let (line, network) = lent(device, tunnels, claims)?;
        lines.push_str(&line);
        joined.insert(network);
    }

    let mut files = Vec::new();
    if let Some(within) = keys.map(|keys| keys.join("wireguard"))
        && let Ok(peers) = std::fs::read_dir(&within)
    {
        for peer in peers {
            let peer = peer.with_context(|| format!("reading {}", within.display()))?;
            for file in std::fs::read_dir(peer.path())
                .with_context(|| format!("reading {}", peer.path().display()))?
            {
                let file = file.with_context(|| format!("reading {}", peer.path().display()))?;
                files.push((peer.file_name(), file.path()));
            }
        }
    }
    files.sort();
    for (peer, file) in files {
        let (Some(network), Some(peer)) = (
            file.file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix(".conf")),
            peer.to_str(),
        ) else {
            continue;
        };
        let text = std::fs::read_to_string(&file)
            .with_context(|| format!("reading {}", file.display()))?;
        let joining = atomos_engine::peers::read(&text).ok_or_else(|| {
            anyhow!(
                "{} is no file a device joins with, as the build writes one",
                file.display()
            )
        })?;
        let _ = writeln!(
            lines,
            "{network}\t{peer}\t{}\t{}\t{}\t{}\t{}",
            joining.address, joining.private, joining.server, joining.port, joining.allowed
        );
        joined.insert(network.to_owned());
    }
    for tunnel in tunnels
        .iter()
        .filter(|tunnel| !joined.contains(&tunnel.network))
    {
        let server = [keys.map(PathBuf::as_path), shared]
            .into_iter()
            .flatten()
            .find_map(|keys| {
                std::fs::read_to_string(keys.join(format!("wireguard-{}.pub", tunnel.network))).ok()
            });
        let (Some(aside), Some(server)) = (&tunnel.aside, server) else {
            continue;
        };
        let pair = atomos_engine::material::WireGuardPair::the_tests(&tunnel.network)?;
        // Everything through its tunnel: what reaches the machine is the
        // machine's to let through, as for every device the prober is.
        let _ = writeln!(
            lines,
            "{}\t{THE_TESTS}\t{aside}\t{}\t{}\t{}\t0.0.0.0/0",
            tunnel.network,
            pair.private(),
            server.trim(),
            tunnel.port
        );
    }
    Ok((!lines.is_empty()).then_some(lines))
}

/// The line of the device `borrowed` names, and its network: its file read
/// as the build reads a device's file, its network one of the image's own
/// `tunnels`, and its key the one the image's `claims` say its tunnel lets
/// in for it, at the address its file says.
///
/// # Errors
///
/// The file unread or no device's file, or a device the image does not let
/// in with it.
fn lent(
    borrowed: &Borrowed,
    tunnels: &[atomos_config::expectations::wire::Tunnel],
    claims: &str,
) -> Result<(String, String)> {
    let Borrowed {
        network,
        name,
        file,
    } = borrowed;
    let said = || format!("--peer {network}/{name}={}", file.display());
    if !tunnels.iter().any(|tunnel| &tunnel.network == network) {
        bail!(
            "{}: the image has no network {network:?} of its own that WireGuard makes, which a \
             device's file stands on",
            said()
        );
    }
    let text = std::fs::read_to_string(file).with_context(|| format!("{}: reading it", said()))?;
    let joining = atomos_engine::peers::read(&text).ok_or_else(|| {
        anyhow!(
            "{}: no file a device joins with -- wg-quick's, with its [Interface]'s key and \
             address and its [Peer]'s key, endpoint and what goes through",
            said()
        )
    })?;
    // What the machine's tunnel holds for the device, as its claim asks
    // `wg show <tunnel> allowed-ips`: the device's key, a tab, its address.
    let claimed = format!("wireguard:peer/{network}/{name}\t");
    let declared = claims
        .lines()
        .find_map(|line| line.strip_prefix(&claimed))
        .and_then(|rest| rest.split('\t').nth(3))
        .and_then(|needle| needle.split_once("\\t"))
        .ok_or_else(|| {
            anyhow!(
                "{}: the image lets in no device {name:?} on {network:?}",
                said()
            )
        })?;
    let made = atomos_engine::material::WireGuardPair::kept(name, &joining.private)
        .with_context(|| format!("{}: its private key", said()))?;
    if made.public() != declared.0 {
        bail!(
            "{}: its key is not the one the image lets in for {name}, whose public half is {}",
            said(),
            declared.0
        );
    }
    if !declared.1.starts_with(&format!("{}/32", joining.address)) {
        bail!(
            "{}: its address is {}, and the image lets {name} in at {}",
            said(),
            joining.address,
            declared.1.split("\\n").next().unwrap_or_default()
        );
    }
    Ok((
        format!(
            "{network}\t{name}\t{}\t{}\t{}\t{}\t{}\n",
            joining.address, joining.private, joining.server, joining.port, joining.allowed
        ),
        network.clone(),
    ))
}

/// The copy of the image's vault the test opens (Q-170): from the vault
/// named for it, opened with its passphrase and sealed under one of the run's
/// own.
/// The copy of the image's vault the test opens, where it opens one at
/// boot and is not fitted for a test already -- which a WLAN it joins needs:
/// the access point the test stands for lets in with the passphrase the
/// machine is given, which only that copy holds.
fn copied(asked: &Asked<'_>, carried: &Carried, display: &str) -> Result<Option<Shadow>> {
    let shadow = match carried.vault {
        Some(way) if !carried.fitted => Some(shadow(asked, way, display)?),
        _ => None,
    };
    if let (Some(aerial), None) = (carried.radios.first(), &shadow) {
        bail!(
            "{display} joins the WLAN {}, whose passphrase is in a vault the test does not open: \
             one a TPM opens, or an image fitted for a test already",
            aerial.radio.network
        );
    }
    Ok(shadow)
}

fn shadow(asked: &Asked<'_>, way: Unlock, display: &str) -> Result<Shadow> {
    let Some(path) = asked.vault else {
        bail!(
            "{display} opens its vault at boot by its {}, and a test opens a copy of it under a \
             passphrase of its own: name the vault it was built with, --vault <file>, or test \
             the configuration it is beside",
            way.as_str()
        );
    };
    let (written, passphrase, vault) = crate::vault::shadow(path, asked.opened, asked.asking)
        .with_context(|| format!("{display}: the test's copy of its vault"))?;
    Ok(Shadow {
        written,
        passphrase,
        way,
        vault,
    })
}

/// How the machine is handed the copy's passphrase: as its hypervisor hands
/// the credential, from `credential` -- a file only this user reads -- or
/// typed at its console.
fn opened<'a>(shadow: &'a Shadow, credential: &'a Path) -> Result<qemu::Opened<'a>> {
    match shadow.way {
        Unlock::Hypervisor => {
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(credential)
                .with_context(|| format!("creating {}", credential.display()))?;
            std::io::Write::write_all(
                &mut file,
                format!(
                    "io.systemd.credential:atomos.vault={}",
                    shadow.passphrase.expose_secret()
                )
                .as_bytes(),
            )
            .with_context(|| format!("writing {}", credential.display()))?;
            Ok(qemu::Opened::Credential(credential))
        }
        Unlock::Passphrase | Unlock::Tpm => Ok(qemu::Opened::Typed(&shadow.passphrase)),
    }
}

/// The providers the image dials, each in front of its network's wire: the
/// account its world names let in with the password the vault holds for it,
/// and the prober beyond it. With the wire each stands on, by its index.
fn providers(
    carried: &Carried,
    shadow: Option<&Shadow>,
    run: &Path,
) -> Result<Vec<(usize, atomos_pppoe::Concentrator)>> {
    carried
        .providers
        .iter()
        .enumerate()
        .map(|(index, provider)| {
            let network = &provider.network;
            let wire = carried
                .wires
                .iter()
                .position(|wire| wire.carries.iter().any(|(on, _)| on == network))
                .ok_or_else(|| anyhow!("{network} dials a provider, and is on no wire"))?;
            let others = carried.wires[wire].carries.len() - 1;
            if others > 0 {
                bail!(
                    "{network} dials a provider on a wire that carries {others} more network(s): \
                     the provider stands on a wire of its own"
                );
            }
            let Some(shadow) = shadow else {
                bail!(
                    "{network} dials a provider whose password is in a vault the test does not \
                     open: one a TPM opens, or an image fitted for a test already"
                );
            };
            let password = shadow.vault.get(&provider.entry).with_context(|| {
                format!(
                    "the password of {network}'s provider, {:?} in the vault",
                    provider.entry
                )
            })?;
            let at = run.join(format!("provider{index}"));
            std::fs::create_dir_all(&at).with_context(|| format!("creating {}", at.display()))?;
            // PAP asked for first, and CHAP taken where the image asks for
            // it instead: an image's configuration may refuse either.
            let concentrator = atomos_pppoe::Concentrator::start(
                &at,
                atomos_pppoe::Terms {
                    account: provider.account.clone(),
                    password: SecretBox::new(Box::from(password.expose_secret().as_slice())),
                    proof: atomos_pppoe::Proof::Pap,
                    beyond: true,
                },
            )
            .with_context(|| format!("standing a provider in front of {network}"))?;
            Ok((wire, concentrator))
        })
        .collect()
}

/// The prober's cards: one on each of the image's wires -- on the world's
/// side of a provider that stands on it, or what overrides it -- and those
/// beyond them.
fn probers_cards(
    carried: &Carried,
    Wiring {
        providers,
        overrides,
        beyond,
    }: &Wiring<'_>,
    wire: &dyn Fn(usize) -> PathBuf,
) -> Vec<qemu::Card> {
    carried
        .wires
        .iter()
        .enumerate()
        .map(|(index, on)| qemu::Card {
            address: on.prober.clone(),
            slot: None,
            network: overrides.get(&index).map_or_else(
                || {
                    providers
                        .iter()
                        .find(|(at, _)| *at == index)
                        .and_then(|(_, provider)| provider.beyond_netdev())
                        .map_or_else(|| qemu::wire(&wire(index), true), str::to_owned)
                },
                |(_, theirs)| theirs.clone(),
            ),
            dump: None,
        })
        .chain(beyond.iter().cloned())
        .collect()
}

/// The image under test, booted from `disk` with a card on each wire, and
/// the prober booted from its own, with a card on the other end of each and
/// the image's claims, networks, world and wires handed to it -- each
/// started from the disk beside its own, where it has one; the image handed
/// what opens its vault, where it opens one.
fn machines<'a>(
    carried: &'a Carried,
    run: &Path,
    (disk, started_from, vault, credentials): (
        &'a Path,
        Option<&'a Path>,
        Option<qemu::Opened<'a>>,
        Vec<PathBuf>,
    ),
    prober: Option<(&'a Path, &'a Path, &str, Beside<'_>)>,
    (
        Wiring {
            providers,
            overrides,
            beyond,
        },
        memory,
        asked,
        capture,
    ): (Wiring<'_>, Option<u64>, bool, bool),
) -> Result<(qemu::Machine<'a>, Option<qemu::Machine<'a>>)> {
    let wire = |index: usize| run.join(format!("wire{index}.sock"));
    // A wire a provider stands on is two: the image's card on the provider's,
    // the prober's on the world's side of it.
    let provider = |index: usize| {
        providers
            .iter()
            .find(|(on, _)| *on == index)
            .map(|(_, provider)| provider)
    };
    let disk_slot = plan::disk_slot(&carried.wires).map_err(|why| anyhow!(why))?;
    let started_from = started_from
        .map(|disk| {
            plan::start_slot(&carried.wires, disk_slot)
                .map(|slot| qemu::Start { disk, slot })
                .map_err(|why| anyhow!(why))
        })
        .transpose()?;
    let image = qemu::Machine {
        name: "image",
        disk,
        format: qemu_format(carried.image.format),
        disk_slot,
        memory: memory.unwrap_or_else(|| plan::memory(carried.image.uki.len() as u64)),
        clock: qemu::Clock::under_test(),
        cards: carried
            .wires
            .iter()
            .enumerate()
            .map(|(index, on)| qemu::Card {
                address: on.card.clone(),
                slot: match on.placed {
                    plan::Placed::Slot(slot) => Some(slot),
                    plan::Placed::Anywhere => None,
                },
                // A switch's port where another machine shares the wire.
                network: overrides.get(&index).map_or_else(
                    || {
                        provider(index).map_or_else(
                            || qemu::wire(&wire(index), false),
                            |provider| provider.netdev().to_owned(),
                        )
                    },
                    |(ours, _)| ours.clone(),
                ),
                dump: capture.then(|| run.join(format!("card{index}.pcap"))),
            })
            .collect(),
        handed: Vec::new(),
        started_from,
        vault,
        credentials,
        stood_in: Vec::new(),
        asked: asked
            .then(|| {
                let disks = [Some(disk_slot), started_from.map(|start| start.slot)];
                plan::asked_slot(
                    &carried.wires,
                    &disks.into_iter().flatten().collect::<Vec<_>>(),
                )
            })
            .transpose()
            .map_err(|why| anyhow!(why))?,
    };
    let prober = match prober {
        Some((disk, started_from, asking, keys)) => Some(qemu::Machine {
            name: "prober",
            disk,
            format: "qcow2",
            disk_slot: PROBER_DISK_SLOT,
            memory: PROBER_MEMORY,
            clock: qemu::Clock::Real,
            cards: probers_cards(
                carried,
                &Wiring {
                    providers,
                    overrides,
                    beyond,
                },
                &wire,
            ),
            handed: handed(run, carried, asking, keys)?,
            started_from: Some(qemu::Start {
                disk: started_from,
                slot: plan::start_slot(&[], PROBER_DISK_SLOT).map_err(|why| anyhow!(why))?,
            }),
            vault: None,
            credentials: Vec::new(),
            // Always: the operator's tests are asked on it once the image
            // has answered (Q-186), and every claim it asks while the image
            // breaks it.
            stood_in: Vec::new(),
            asked: Some(
                plan::start_slot(&[], PROBER_DISK_SLOT)
                    .and_then(|start| plan::asked_slot(&[], &[PROBER_DISK_SLOT, start]))
                    .map_err(|why| anyhow!(why))?,
            ),
        }),
        None => None,
    };
    Ok((image, prober))
}

/// Start both machines, the prober first so that it is on every wire when
/// the image comes up, and wait for what each says: the image's answers,
/// where a daemon in it gives them, and the prober's.
fn asked_by_both(
    output: &Output,
    (display, disturbing, left): (&str, &[Disturbance], &BTreeMap<String, String>),
    carried: &Carried,
    run: &Path,
    (image, prober): (&qemu::Machine<'_>, Option<&qemu::Machine<'_>>),
    dialed: &[(&str, &atomos_pppoe::Concentrator)],
) -> Result<(String, String, Vec<Disturbed>)> {
    let route = output.route(format!("Test {display}"));
    let standing = prober.map(|_| {
        route.add(format!(
            "Start the prober on {} wire{}",
            carried.wires.len(),
            if carried.wires.len() == 1 { "" } else { "s" }
        ))
    });
    let starting = route.add(format!("Start {display}"));
    let answering = route.add("Wait for its answers to what is asked from inside");
    let probing = prober.map(|_| route.add("Wait for the prober's answers from every network"));
    let testing = operators_step(&route, carried, prober);
    route.plan();
    let counting = Counting::said(output, answered_by_the_machines(carried, left));

    let mut prober_running = match (standing, prober) {
        (Some(step), Some(prober)) => Some(route.run(step, || {
            let mut running = prober.start(run)?;
            last_said(
                &mut running,
                "the prober",
                "standing on its wires",
                STANDING,
                "TESTD probed ",
                |said| said.contains("TESTD probing"),
            )?;
            Ok::<_, anyhow::Error>(running)
        })?),
        _ => None,
    };
    let mut running = route.run(starting, || image.start(run))?;
    let image_said = route.run(answering, || {
        let mut telling =
            Telling::new(output, |line: &str| answer_told(line, "TESTD ")).counted(&counting);
        last_said(
            &mut running,
            display,
            "the summary of its answers",
            ANSWERING,
            "TESTD ",
            |said| {
                telling.heard(said);
                report::summed_up(said, "TESTD ")
            },
        )
    })?;
    let prober_said = match (probing, prober_running.as_mut()) {
        (Some(step), Some(prober)) => route.run(step, || {
            let mut telling = Telling::new(output, |line: &str| answer_told(line, "TESTD probed "))
                .counted(&counting);
            last_said(
                prober,
                "the prober",
                "the summary of what it asked",
                PROBING,
                "TESTD probed ",
                |said| {
                    telling.heard(said);
                    report::summed_up(said, "TESTD probed ")
                },
            )
        })?,
        _ => String::new(),
    };
    let prober_said = match (testing, prober_running.as_mut()) {
        (Some(step), Some(prober)) => {
            let asked = route.run(step, || {
                asked_once(output, prober, &image_said, Some(&counting))
            })?;
            prober_said + &asked
        }
        _ => prober_said,
    };
    // Disturbed once every claim held (Q-187): a machine whose claims did not
    // all hold fails as it is, and disturbing it would say nothing more.
    let failed = |said: &str, prefix: &str| {
        said.lines()
            .filter_map(|line| report::answered(line, prefix))
            .any(|claim| matches!(claim.answer, Answer::Failed(_)))
    };
    let disturbed = if disturbing.is_empty()
        || failed(&image_said, "TESTD ")
        || failed(&prober_said, "TESTD probed ")
    {
        Vec::new()
    } else {
        let mut held = report::held(&image_said, "TESTD ");
        held.extend(report::held(&prober_said, "TESTD probed "));
        disturbing::disturbed(
            output,
            display,
            &mut Machines {
                image: &mut running,
                cards: image.cards.len(),
                prober: prober_running.as_mut(),
                dialed,
            },
            &held,
            disturbing,
        )?
    };
    Ok((image_said, prober_said, disturbed))
}

/// The step that asks the operator's tests the image leaves to the prober,
/// where a prober runs and the image carries any of the operator's tests.
fn operators_step(
    route: &atomos_output::Route,
    carried: &Carried,
    prober: Option<&qemu::Machine<'_>>,
) -> Option<usize> {
    prober
        .filter(|_| report::tests_in(&carried.claims))
        .map(|_| route.add("Ask the prober the operator's tests it asks, once each"))
}

/// The operator's tests the image's daemon left to the prober (Q-186),
/// asked on the prober's line once each -- now that the machine has answered
/// for itself, which is when it has come up: the lines the prober answered
/// them with, each told as it comes.
fn asked_once(
    output: &Output,
    prober: &mut qemu::Running,
    image_said: &str,
    counting: Option<&Counting>,
) -> Result<String> {
    let mut telling = Telling::new(output, |line: &str| answer_told(line, "TESTD probed "));
    if let Some(counting) = counting {
        telling = telling.counted(counting);
    }
    let mut said = String::new();
    for id in report::left_to_the_prober(image_said) {
        let line = prober.told(&format!("ask {id}"), A_TEST, |line| {
            report::answered(line, "TESTD probed ").is_some_and(|claim| claim.id == id)
        })?;
        said.push_str(&line);
        said.push('\n');
        telling.heard(&said);
    }
    Ok(said)
}

/// Wait for the image booted to break what it claims (Q-239), and break it:
/// both machines answering as at the first boot; then each claim the prober
/// answered as holding broken by the image and asked by the prober, mended
/// and asked again; then, told to on its line, the image breaking every claim
/// it answered as holding, asking it, mending it and asking it again. The
/// prober's first, while the machine is as it started: a session the inside
/// run dials again is a new one with a new address, which the prober does
/// not know. A line each as it comes; all of them, as the image's daemon
/// says them.
fn broken_by(
    output: &Output,
    (display, first): (&str, &str),
    (carried, unbroken): (&Carried, &BTreeMap<String, String>),
    run: &Path,
    image: &qemu::Machine<'_>,
    prober: Option<&qemu::Machine<'_>>,
) -> Result<String> {
    let route = output.route(format!("Break what {display} claims"));
    let standing = prober.map(|_| {
        route.add(format!(
            "Start the prober on {} wire{}",
            carried.wires.len(),
            if carried.wires.len() == 1 { "" } else { "s" }
        ))
    });
    let starting = route.add(format!("Start {display} again"));
    let answering = route.add("Wait for its answers");
    let probing = prober.map(|_| route.add("Wait for the prober's answers"));
    let testing = operators_step(&route, carried, prober);
    let from_the_networks =
        prober.map(|_| route.add("Break each the prober asks while it asks, and mend it"));
    let breaking = route.add("Break each claim that held, ask it, mend it and ask it again");
    route.plan();

    let mut prober_running = match (standing, prober) {
        (Some(step), Some(prober)) => Some(route.run(step, || {
            let mut running = prober.start(run)?;
            last_said(
                &mut running,
                "the prober",
                "standing on its wires",
                STANDING,
                "TESTD probed ",
                |said| said.contains("TESTD probing"),
            )?;
            Ok::<_, anyhow::Error>(running)
        })?),
        _ => None,
    };
    let mut running = route.run(starting, || image.start(run))?;
    let image_said = route.run(answering, || {
        last_said(
            &mut running,
            display,
            "the summary of its answers",
            ANSWERING,
            "TESTD ",
            |said| report::summed_up(said, "TESTD "),
        )
    })?;
    let prober_said = match (probing, prober_running.as_mut()) {
        (Some(step), Some(prober)) => route.run(step, || {
            last_said(
                prober,
                "the prober",
                "the summary of what it asked",
                PROBING,
                "TESTD probed ",
                |said| report::summed_up(said, "TESTD probed "),
            )
        })?,
        _ => String::new(),
    };
    // The operator's tests the prober asks are broken with the rest of what
    // it asks, once they were asked as at the first boot.
    let prober_said = match (testing, prober_running.as_mut()) {
        (Some(step), Some(prober)) => {
            let asked = route.run(step, || asked_once(output, prober, &image_said, None))?;
            prober_said + &asked
        }
        _ => prober_said,
    };
    let (asked, counting) = to_break(
        output,
        from_the_networks.is_some(),
        (first, &prober_said, &image_said),
    );
    let mut asked_from_the_networks = String::new();
    if let (Some(step), Some(prober)) = (from_the_networks, prober_running.as_mut()) {
        asked_from_the_networks = route.run(step, || {
            each_from_a_network(
                (output, &counting),
                (&asked, unbroken),
                &mut running,
                prober,
            )
        })?;
    }
    let said = route.run(breaking, || {
        let from = running.said().len();
        running.tell("break")?;
        let mut telling = Telling::new(output, broken_told).counted(&counting);
        let said = last_said(
            &mut running,
            display,
            "the summary of what it broke",
            BREAKING,
            "TESTD broken ",
            |said| {
                let since = said.get(from..).unwrap_or_default();
                telling.heard(since);
                report::summed_up(since, "TESTD broken ")
            },
        )?;
        Ok::<_, anyhow::Error>(said.get(from..).unwrap_or_default().to_owned())
    })?;
    Ok(said + &asked_from_the_networks)
}

/// Each of `asked` broken from the networks while the prober asks it, and
/// mended -- where `unbroken` does not leave it so -- told, counted, as it
/// comes: a line each, as the daemon would say it.
fn each_from_a_network(
    (output, counting): (&Output, &Counting),
    (asked, unbroken): (&BTreeMap<String, String>, &BTreeMap<String, String>),
    image: &mut qemu::Running,
    prober: &mut qemu::Running,
) -> Result<String> {
    let mut lines = String::new();
    for (id, origin) in asked {
        let came = unless_unbroken(unbroken, id, || broken_from_a_network(image, prober, id))?;
        let line = report::broken_line(id, origin, &came);
        if let Some(told) = broken_told(&line) {
            output.outcome(told.outcome, &counting.next(&told.what), &told.why);
        }
        lines.push_str(&line);
        lines.push('\n');
    }
    Ok(lines)
}

/// What the prober breaks from the networks, where it does: what held as
/// the first boot's prober asked it -- the round it does not ask again --
/// and the operator's tests as this boot's asked them, the later answer of
/// a claim being its own. And how many are broken in all, with what held as
/// the image answered it this boot: each counted as it is (round 15's 3.2).
fn to_break(
    output: &Output,
    from_the_networks: bool,
    (first, prober_said, image_said): (&str, &str, &str),
) -> (BTreeMap<String, String>, Counting) {
    let asked = if from_the_networks {
        report::held(&format!("{first}{prober_said}"), "TESTD probed ")
    } else {
        BTreeMap::new()
    };
    let of = asked.len() + report::held(image_said, "TESTD ").len();
    (asked, Counting::saying(output, of, "broken"))
}

/// How long one claim's breaker or mender has: a service that takes half a
/// minute to come back, and the daemon's own patience with it.
const ONE: Duration = Duration::from_mins(2);

/// How long the prober has to ask one claim once: a port scan's patience.
const ONCE: Duration = Duration::from_mins(1);

/// How long the prober has to ask one of the operator's tests: the longest
/// a test may take, ten minutes, and a minute to ask it in.
const A_TEST: Duration = Duration::from_mins(11);

/// How long a claim the prober asks is asked again while it holds after it
/// was broken, and while it fails after it was mended.
const WHILE_BROKEN: Duration = Duration::from_secs(10);
const ONCE_MENDED: Duration = Duration::from_secs(45);

/// The claim `id`, which the prober asks, broken by the image, asked by the
/// prober -- it must fail -- mended, and asked again -- it must hold.
fn broken_from_a_network(
    image: &mut qemu::Running,
    prober: &mut qemu::Running,
    id: &str,
) -> Result<Broken> {
    let broke = image.told(&format!("break {id}"), ONE, |line| {
        report::done(line, "broke", id).is_some()
    })?;
    if let Some(Err(why)) = report::done(&broke, "broke", id) {
        // A breaker that would not run is wrong; a claim with none says why.
        return Ok(match why.strip_prefix(NOT_BROKEN) {
            Some(_) => Broken::Unmended(why),
            None => Broken::None(why),
        });
    }
    let broken = asked_until(prober, id, WHILE_BROKEN, false)?;
    let mended = image.told(&format!("mend {id}"), ONE, |line| {
        report::done(line, "mended", id).is_some()
    })?;
    if let Some(Err(why)) = report::done(&mended, "mended", id) {
        return Ok(Broken::Unmended(format!("it could not be mended: {why}")));
    }
    let again = asked_until(prober, id, ONCE_MENDED, true)?;
    Ok(match (broken, again) {
        (_, Some(why)) => Broken::Unmended(format!("it does not hold again: {why}")),
        (None, None) => Broken::Held("it held while it was broken".to_owned()),
        (Some(_), None) => Broken::Failed,
    })
}

/// What `broken` makes of claim `id`, unless the run leaves it unbroken:
/// answered, and not broken again, where `unbroken` says so.
fn unless_unbroken(
    unbroken: &BTreeMap<String, String>,
    id: &str,
    broken: impl FnOnce() -> Result<Broken>,
) -> Result<Broken> {
    match unbroken.get(id) {
        Some(selector) => Ok(Broken::None(format!(
            "answered, and not broken in this run: --unbroken {selector}"
        ))),
        None => broken(),
    }
}

/// How the image's daemon begins why a breaker would not run.
const NOT_BROKEN: &str = "it could not be broken: ";

/// Ask the prober the claim `id` until it holds -- `holding` -- or fails, or
/// `patience` is over: why it failed the last time it was asked, or nothing
/// where it held.
fn asked_until(
    prober: &mut qemu::Running,
    id: &str,
    patience: Duration,
    holding: bool,
) -> Result<Option<String>> {
    let started = std::time::Instant::now();
    // One of the operator's tests is given as long as one may take: a scan
    // of every port, an audit.
    let once = if report::operators(id) { A_TEST } else { ONCE };
    loop {
        let line = prober.told(&format!("ask {id}"), once, |line| {
            report::answered(line, "TESTD probed ").is_some_and(|claim| claim.id == id)
        })?;
        let why = match report::answered(&line, "TESTD probed ").map(|claim| claim.answer) {
            Some(Answer::Held) => None,
            Some(Answer::Failed(why) | Answer::Unasked(why) | Answer::Unbuilt(why)) => Some(why),
            None => Some(format!("the prober said {line:?}")),
        };
        if why.is_none() == holding || started.elapsed() >= patience {
            return Ok(why);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The breaking run in a few rows (Q-239): how many claims failed while
/// broken and held again once mended, as they should, and each that did not
/// or that nothing broke, with why.
fn broken_summary(display: &str, claims: &[BrokenClaim]) -> Summary {
    let count = |kind: fn(&Broken) -> bool| claims.iter().filter(|c| kind(&c.broken)).count();
    let held = count(|broken| matches!(broken, Broken::Held(_)));
    let unmended = count(|broken| matches!(broken, Broken::Unmended(_)));
    let none = count(|broken| matches!(broken, Broken::None(_)));
    let mut summary = Summary::new(if held + unmended == 0 {
        "Breaking passed"
    } else {
        "Breaking FAILED"
    });
    summary.row(["Image", display]);
    summary.row(["Broken", &(claims.len() - none).to_string()]);
    summary.row([
        "Failed and mended",
        &count(|broken| matches!(broken, Broken::Failed)).to_string(),
    ]);
    summary.row(["Held while broken", &held.to_string()]);
    summary.row(["Not mended", &unmended.to_string()]);
    summary.row(["Not broken", &none.to_string()]);
    for (heading, which) in [
        (
            "Held while broken, or not mended",
            (|broken: &Broken| match broken {
                Broken::Held(why) | Broken::Unmended(why) => Some(why.as_str()),
                Broken::Failed | Broken::None(_) => None,
            }) as fn(&Broken) -> Option<&str>,
        ),
        ("Not broken", |broken: &Broken| match broken {
            Broken::None(why) => Some(why.as_str()),
            _ => None,
        }),
    ] {
        let rows: Vec<&BrokenClaim> = claims
            .iter()
            .filter(|claim| which(&claim.broken).is_some())
            .collect();
        if rows.is_empty() {
            continue;
        }
        summary.section(heading);
        for claim in rows {
            summary.row([
                claim.id.as_str(),
                claim.origin.as_str(),
                which(&claim.broken).unwrap_or_default(),
            ]);
        }
    }
    summary
}

/// What a daemon says, told a line per claim as each answer arrives (round
/// 14's proposals for the user's side): what holds, what does not and why,
/// what is not built -- or, on a run that breaks them, how each came out of
/// being broken. The summary at the end is the whole of it again.
struct Telling<'a, F> {
    output: &'a Output,
    /// What one line of the daemon's tells, if anything.
    told_by: F,
    /// How much of what it said has been read: whole lines, up to here.
    read: usize,
    /// Each claim's answer as it was told, so that a line the journal says
    /// again is told once -- and a claim answered again, differently, is
    /// told again.
    told: BTreeMap<String, (Outcome, String)>,
    /// How many of how many are told, where they are counted.
    counting: Option<&'a Counting>,
}

/// How many claims of how many are told, across every telling of one boot
/// (round 15's 3.2): each the first time it is told.
struct Counting {
    told: std::cell::Cell<usize>,
    of: usize,
}

impl Counting {
    /// None told yet of `of`, which is said: each claim as it is answered.
    fn said(output: &Output, of: usize) -> Self {
        Self::saying(output, of, "answered")
    }

    /// None told yet of `of`, which is said: each claim as it is `done`.
    fn saying(output: &Output, of: usize, done: &str) -> Self {
        output.note(&format!("{of} claims, each said as it is {done}"));
        Self {
            told: std::cell::Cell::new(0),
            of,
        }
    }

    /// `what`, told as the next of how many there are.
    fn next(&self, what: &str) -> String {
        self.told.set(self.told.get() + 1);
        format!("{what} {} of {}", self.told.get(), self.of)
    }
}

/// How many claims the machines answer of what `carried` claims (round
/// 15's 3.2): every one but those `left` out and those the run answers
/// itself -- what crossed the wires, and each file the build wrote.
fn answered_by_the_machines(carried: &Carried, left: &BTreeMap<String, String>) -> usize {
    carried
        .claims
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|fields| {
            fields
                .first()
                .is_some_and(|id| !left.contains_key(*id) && *id != WIRES)
                && fields.get(3) != Some(&"artefact")
        })
        .count()
}

/// What one line tells of one claim: the claim, `<id> [<origin>]`, how it
/// came out and why.
struct Told {
    id: String,
    what: String,
    outcome: Outcome,
    why: String,
}

impl<'a, F: Fn(&str) -> Option<Told>> Telling<'a, F> {
    fn new(output: &'a Output, told_by: F) -> Self {
        Self {
            output,
            told_by,
            read: 0,
            told: BTreeMap::new(),
            counting: None,
        }
    }

    /// This, each claim told the first time with how many of how many it is.
    fn counted(self, counting: &'a Counting) -> Self {
        Self {
            counting: Some(counting),
            ..self
        }
    }

    /// Tell what is new in `said`, all the daemon has said so far.
    fn heard(&mut self, said: &str) {
        let whole = said.rfind('\n').map_or(0, |end| end + 1);
        for line in said.get(self.read..whole).unwrap_or_default().lines() {
            let Some(told) = (self.told_by)(line) else {
                continue;
            };
            let now = (told.outcome, told.why);
            if self.told.get(&told.id) == Some(&now) {
                continue;
            }
            let what = match self.counting {
                Some(counting) if !self.told.contains_key(&told.id) => counting.next(&told.what),
                _ => told.what,
            };
            self.output.outcome(now.0, &what, &now.1);
            self.told.insert(told.id, now);
        }
        self.read = self.read.max(whole);
    }
}

/// What a line of a daemon's answers tells, where it begins with `prefix`:
/// a claim not asked there is told by whoever asks it.
fn answer_told(line: &str, prefix: &str) -> Option<Told> {
    let claim = report::answered(line, prefix)?;
    let (outcome, why) = match claim.answer {
        Answer::Held => (Outcome::Held, String::new()),
        Answer::Failed(why) => (Outcome::Failed, why),
        Answer::Unbuilt(why) => (Outcome::Unbuilt, why),
        Answer::Unasked(_) => return None,
    };
    Some(Told {
        what: format!("{} [{}]", claim.id, claim.origin),
        id: claim.id,
        outcome,
        why,
    })
}

/// What a line of the breaking run tells (Q-230): a claim that failed while
/// broken and held again once mended is as it should be.
fn broken_told(line: &str) -> Option<Told> {
    let claim = report::broken(line)?;
    let (outcome, why) = match claim.broken {
        Broken::Failed => (Outcome::Held, String::new()),
        Broken::Held(why) | Broken::Unmended(why) => (Outcome::Failed, why),
        Broken::None(why) => (Outcome::Unbuilt, why),
    };
    Some(Told {
        what: format!("{} [{}]", claim.id, claim.origin),
        id: claim.id,
        outcome,
        why,
    })
}

/// Wait until a machine's daemon has said what `done` looks for -- or that it
/// can ask nothing, which ends what it says as surely and is an error. `done`
/// is asked of all it has said each time it has said more.
fn last_said(
    running: &mut qemu::Running,
    machine: &str,
    waiting_for: &str,
    patience: Duration,
    prefix: &str,
    mut done: impl FnMut(&str) -> bool,
) -> Result<String> {
    let said = running.until(waiting_for, patience, |said| {
        done(said) || report::could_not(said, prefix).is_some()
    })?;
    match report::could_not(&said, prefix) {
        Some(why) => bail!("{machine} could ask nothing: {why}"),
        None => Ok(said),
    }
}

/// What `path` carries: its format, its UKI, and the UKI's claims, networks,
/// world and command line, with the wires its networks need.
fn carried(path: &Path) -> Result<Carried> {
    let display = path.display();
    let image = read::image(path)?;
    let section = |section: Section| -> Result<String> {
        let bytes = uki::carried(&image.uki, section)
            .with_context(|| format!("{display}: reading its {} section", section.name()))?;
        String::from_utf8(bytes.to_vec())
            .with_context(|| format!("{display}: its {} section is not text", section.name()))
    };
    let claims = section(Section::Claims)?;
    let networks = section(Section::Networks)?;
    let world = section(Section::World)?;
    let cmdline = section(Section::Cmdline)?;
    let fitted = atomos_engine::deliver::fitted_for_a_test(cmdline.trim_end_matches(['\0', '\n']));
    let bindings = atomos_config::expectations::wire::bindings(&networks)
        .map_err(|why| anyhow!("{display}: its networks, {why}"))?;
    let stood_in = atomos_config::expectations::wire::world_read(&world)
        .map_err(|why| anyhow!("{display}: its world, {why}"))?;
    let (on_radios, on_wires): (Vec<_>, Vec<_>) = bindings.into_iter().partition(|binding| {
        stood_in
            .radios
            .iter()
            .any(|radio| radio.network == binding.network)
    });
    let mut wires = plan::wires(&on_wires).map_err(|why| anyhow!("{display}: {why}"))?;
    let radios = plan::radios(&stood_in.radios, &on_radios, &mut wires)
        .map_err(|why| anyhow!("{display}: {why}"))?;
    Ok(Carried {
        image,
        claims,
        networks,
        world,
        fitted,
        vault: stood_in.vault,
        providers: stood_in.providers,
        clocks: stood_in.clocks,
        pages: stood_in.pages.into_iter().map(|page| page.host).collect(),
        mounts: stood_in.mounts,
        keeper: stood_in.keeper,
        backup: stood_in.backup,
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
            .collect::<Result<_>>()?,
        radios,
        wires,
    })
}

/// The prober, built from [`PROBER`] into `prober/` under the cache: quick
/// once its steps are kept, like any build. Its disk, and the UKI of the
/// image made from it for a test, which it is started from: the daemon that
/// asks is laid over it as over any image tested.
fn prober(
    root: &Path,
    asked: &Asked<'_>,
    testd: &[u8],
    output: &Output,
) -> Result<(PathBuf, Vec<u8>)> {
    let at = root.join("prober");
    std::fs::create_dir_all(&at).with_context(|| format!("creating {}", at.display()))?;
    // Held until the prober's test image is made from its disk.
    let _taken = taken(&at.join("prober.lock"), || {
        output.note("another test is building the prober on this cache; waiting for it");
    })?;
    let config = at.join("prober.atomos.yaml");
    if std::fs::read_to_string(&config).ok().as_deref() != Some(PROBER) {
        std::fs::write(&config, PROBER).with_context(|| {
            format!("writing the prober's configuration to {}", config.display())
        })?;
    }
    let named = at.join("prober");
    let cache = own_cache(root, &at)?;
    let made = crate::build::build(
        &crate::reading::Place::File(config.clone()),
        &Where {
            output: Some(&named),
            init: asked.building.init,
            keyring: None,
            dyndns: None,
            cache: Some(&cache),
            cache_size: asked.building.cache_size,
            keys: None,
            settings: None,
        },
        crate::Inputs::NOW,
        Wanted::WhatShips,
        (output, asked.asking),
        Afterwards::Untold,
    )
    .context("building the prober")?;
    let disk = made
        .first
        .ok_or_else(|| anyhow!("the prober's build wrote no disk"))?;
    let shipped = read::image(&disk)?;
    let fitted = fitted_for_a_test(root, &shipped.uki, testd)?;
    Ok((disk, fitted))
}

/// The prober's own cache, in its directory `at` beside the test's cache
/// `root`: its steps are never the machine's -- a machine built from nothing
/// still finds the prober built, and tests that share the prober's directory
/// share its build. The downloads are the test's cache's, linked in by where
/// they really are: blobs checked against their digests and packages against
/// the signed index, whoever fetched them. Taken under the prober's lock.
fn own_cache(root: &Path, at: &Path) -> Result<PathBuf> {
    let cache = at.join("cache");
    std::fs::create_dir_all(&cache).with_context(|| format!("creating {}", cache.display()))?;
    for shared in ["blobs", "packages"] {
        let theirs = root.join(shared);
        std::fs::create_dir_all(&theirs)
            .with_context(|| format!("creating {}", theirs.display()))?;
        let theirs = std::fs::canonicalize(&theirs)
            .with_context(|| format!("finding where {} is", theirs.display()))?;
        let ours = cache.join(shared);
        // Linked again where it leads anywhere else -- a cache that is gone,
        // or another one sharing the prober: under the lock, so one at a
        // time.
        match std::fs::read_link(&ours) {
            Ok(leads) if leads == theirs => {}
            Ok(_) => {
                std::fs::remove_file(&ours)
                    .with_context(|| format!("removing {}", ours.display()))?;
                std::os::unix::fs::symlink(&theirs, &ours).with_context(|| {
                    format!("linking {} to {}", ours.display(), theirs.display())
                })?;
            }
            Err(_) => std::os::unix::fs::symlink(&theirs, &ours)
                .with_context(|| format!("linking {} to {}", ours.display(), theirs.display()))?,
        }
    }
    Ok(cache)
}

/// The lock at `path`, taken: two tests on one cache build the prober into the
/// same files, and each would put the other's half-written disk in place.
/// `waiting` is called once when another test has it, which this one waits
/// for -- as long as its build takes, and not silently.
fn taken(path: &Path, waiting: impl FnOnce()) -> Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            waiting();
            file.lock()
                .with_context(|| format!("waiting for {}", path.display()))?;
        }
        Err(std::fs::TryLockError::Error(error)) => {
            return Err(error).with_context(|| format!("locking {}", path.display()));
        }
    }
    Ok(file)
}

/// `text` written to `file` whole or not at all: a report cut short by a full
/// disk would be read as one whose claims were fewer.
fn whole(file: &Path, text: &str) -> std::io::Result<()> {
    let mut partial = file.as_os_str().to_owned();
    partial.push(".partial");
    std::fs::write(&partial, text).and_then(|()| std::fs::rename(&partial, file))
}

/// A directory for this run's files -- the firmware's variables, the serial
/// logs, the wires -- that only this user can open: a wire is a socket, and
/// whoever can open it is on the network.
fn workspace(root: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt as _;
    // One a run, and a command that makes several -- a project's, a build
    // for each machine and a test for each -- a number after the first.
    static MADE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let runs = root.join("test");
    std::fs::create_dir_all(&runs).with_context(|| format!("creating {}", runs.display()))?;
    let run = match MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed) {
        0 => runs.join(std::process::id().to_string()),
        later => runs.join(format!("{}-{later}", std::process::id())),
    };
    // A run of this number before, which ended without cleaning up: its files
    // are this user's, and no run is using them.
    if run.exists() {
        std::fs::remove_dir_all(&run)
            .with_context(|| format!("removing {}, left by an earlier run", run.display()))?;
    }
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&run)
        .with_context(|| format!("creating {}", run.display()))?;
    Ok(run)
}

/// A disk around a UKI, for a machine to start from: an ESP with it where
/// the firmware looks, written by the build's own disk writer, and named
/// after the machine.
fn around(run: &Path, machine: &str, uki: &[u8]) -> Result<PathBuf> {
    use atomos_image::disk::{self, Layout};
    use atomos_image::gpt::Guid;
    let path = run.join(format!("{machine}.start.qcow2"));
    let mut file =
        std::fs::File::create(&path).with_context(|| format!("creating {}", path.display()))?;
    disk::write(
        &Layout {
            guid: Guid::from_bytes(*b"atomos test disk"),
            esp: Guid::from_bytes(*b"atomos test esp "),
            uki,
            beside: &[],
            data: Vec::new(),
            whole: None,
        },
        &mut file,
    )
    .with_context(|| format!("writing a disk around the UKI to {}", path.display()))?;
    Ok(path)
}

/// The image a test boots, made from the UKI that ships
/// ([`atomos_engine::deliver::tested`]) and kept in the cache under that UKI's
/// SHA-256 -- never beside the image or in the project (Q-184): made again
/// only when it is not there.
fn fitted_for_a_test(root: &Path, shipped: &[u8], testd: &[u8]) -> Result<Vec<u8>> {
    let directory = root.join("tests");
    std::fs::create_dir_all(&directory)
        .with_context(|| format!("creating {}", directory.display()))?;
    let hex = |bytes: &[u8]| {
        bytes.iter().fold(String::new(), |mut out, byte| {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
            out
        })
    };
    let digest = hex(&atomos_engine::keys::digest(shipped));
    // Named by the daemon too: a newer daemon is a different test image.
    let daemon = hex(&atomos_engine::keys::digest(testd)[..8]);
    let path = directory.join(format!("{digest}-{daemon}.efi"));
    if let Ok(kept) = std::fs::read(&path) {
        return Ok(kept);
    }
    let fitted = atomos_engine::deliver::tested(
        shipped,
        testd,
        atomos_engine::deliver::TestParts::default(),
    )
    .context("making the image a test boots from the one that ships")?;
    // Whole or not at all: a test image cut short by a full disk would be
    // taken for one the next time. Its partial file is this process's own: a
    // test of the same image on the same cache writes the same bytes, and
    // either's rename leaves them whole.
    let partial = directory.join(format!(
        "{digest}-{daemon}.efi.{}.partial",
        std::process::id()
    ));
    std::fs::write(&partial, &fitted)
        .and_then(|()| std::fs::rename(&partial, &path))
        .with_context(|| format!("keeping the test image in {}", path.display()))?;
    Ok(fitted)
}

/// The files the prober is handed: the claims it asks -- the image's, or
/// none -- the image's networks and world, which of its cards is on which
/// wire, and the world's names, signed for the run with a key of its own
/// (Q-151), and its clock, certified for the run for every time server the
/// image keeps time from (Q-150), the provider of its domain (Q-135) and
/// the pages its project's tests ask it for (M1.7): the prober serves them
/// and holds no key but the clock's -- and, standing
/// for that provider, the secret the machine keeps its domain with, in the
/// run's directory, which only this user reads.
fn handed(
    run: &Path,
    carried: &Carried,
    asking: &str,
    keys: Beside<'_>,
) -> Result<Vec<(&'static str, PathBuf)>> {
    // The provider's hosts and the pages' named and certified as the time
    // servers are.
    let served: Vec<String> = carried
        .clocks
        .iter()
        .chain(keys.provider.iter().flat_map(|provided| &provided.hosts))
        // A target by its name stands where the zone puts it; one by its
        // address, there.
        .chain(
            keys.backed
                .iter()
                .map(|backed| &backed.host)
                .filter(|host| host.parse::<std::net::Ipv4Addr>().is_err()),
        )
        .chain(&carried.pages)
        .chain(keys.besides.iter().flat_map(|besides| &besides.certified))
        .cloned()
        .collect();
    let beside = |own: &str, theirs: fn(&Besides) -> &str| {
        format!("{own}{}", keys.besides.map_or_default(theirs))
    };
    let world =
        atomos_engine::world::signed_naming(std::time::SystemTime::now(), &served, &carried.names)
            .context("signing the world the prober serves")?;
    [
        ("claims", asking.to_owned()),
        (
            "networks",
            beside(&carried.networks, |besides| &besides.world_networks),
        ),
        ("world", beside(&carried.world, |besides| &besides.world)),
        (
            "wires",
            beside(&plan::for_the_prober(&carried.wires), |besides| {
                &besides.world_wires
            }),
        ),
        ("zone", world.zone),
        ("clock", world.clock),
    ]
    .into_iter()
    .chain(keys.authority.map(|root| ("authority", root.to_owned())))
    .chain(keys.devices.map(|devices| ("devices", devices.to_owned())))
    .chain(keys.logins.map(|logins| ("logins", logins.to_owned())))
    .chain(keys.clients.map(|clients| ("postgres", clients.to_owned())))
    .chain(
        keys.provider
            .map(|provided| ("provider", provided.terms.clone())),
    )
    .chain(keys.backed.into_iter().flat_map(|backed| {
        [
            ("backup", backed.terms.clone()),
            ("backup-host-key", backed.host_key.clone()),
        ]
    }))
    .chain(keys.left_out.map(|left| ("left-out", left.to_owned())))
    .chain(keys.unbroken.map(|ids| ("unbroken", ids.to_owned())))
    .chain(keys.unasked.then(|| {
        (
            "unasked",
            "asked a claim at a time, as the breaking run asks it\n".to_owned(),
        )
    }))
    .chain(
        keys.provided
            .map(|provided| ("provided", provided.to_owned())),
    )
    .map(|(name, text)| {
        let file = run.join(name);
        std::fs::write(&file, text).with_context(|| format!("writing {}", file.display()))?;
        Ok((name, file))
    })
    .collect()
}

/// What a configuration's `outputs` calls a file of this format.
fn artefact(format: Format) -> &'static str {
    use atomos_config::schema::Artefact;
    match format {
        Format::Uki => Artefact::Uki,
        Format::Qcow2 => Artefact::Qcow2,
        Format::Raw => Artefact::Raw,
        Format::Vhd => Artefact::Vhd,
        Format::Vmdk => Artefact::Vmdk,
    }
    .as_str()
}

/// QEMU's name for a disk's format.
fn qemu_format(format: Format) -> &'static str {
    match format {
        Format::Uki | Format::Qcow2 => "qcow2",
        Format::Raw => "raw",
        Format::Vhd => "vpc",
        Format::Vmdk => "vmdk",
    }
}

/// Whether the prober said a claim about itself does not hold.
fn prober_doubts_itself(said: &str) -> bool {
    said.lines().any(|line| line.contains("TESTD failed "))
}

/// What the test found: how many claims came out how, and each that did not
/// hold, was not asked, or is about what is not built, with the declaration
/// it came from.
fn summary(display: &str, networks: usize, claims: &[Claim]) -> Summary {
    let count = |kind: fn(&Answer) -> bool| claims.iter().filter(|c| kind(&c.answer)).count();
    let failed = count(|answer| matches!(answer, Answer::Failed(_)));
    let mut summary = Summary::new(if failed == 0 {
        "Test passed"
    } else {
        "Test FAILED"
    });
    summary.row(["Image", display]);
    summary.row([
        "Asked",
        &match networks {
            0 => "from inside, by its daemon".to_owned(),
            wires => format!("from inside, by its daemon, and from its {wires} networks"),
        },
    ]);
    summary.row(["Claims", &claims.len().to_string()]);
    summary.row([
        "Held",
        &count(|answer| matches!(answer, Answer::Held)).to_string(),
    ]);
    summary.row(["Failed", &failed.to_string()]);
    let unasked = count(|answer| matches!(answer, Answer::Unasked(_)));
    let unbuilt = count(|answer| matches!(answer, Answer::Unbuilt(_)));
    summary.row(["Not asked", &unasked.to_string()]);
    summary.row(["Not built", &unbuilt.to_string()]);
    let listed = |summary: &mut Summary, which: fn(&Answer) -> Option<&str>| {
        for claim in claims {
            if let Some(why) = which(&claim.answer) {
                summary.row([claim.id.as_str(), claim.origin.as_str(), why]);
            }
        }
    };
    if failed > 0 {
        summary.section("Failed");
        listed(&mut summary, |answer| match answer {
            Answer::Failed(why) => Some(why),
            _ => None,
        });
    }
    if unasked > 0 {
        summary.section("Not asked");
        listed(&mut summary, |answer| match answer {
            Answer::Unasked(why) => Some(why),
            _ => None,
        });
    }
    if unbuilt > 0 {
        summary.section("Not built");
        listed(&mut summary, |answer| match answer {
            Answer::Unbuilt(why) => Some(why),
            _ => None,
        });
    }
    summary
}

#[cfg(test)]
mod tests {
    use atomos_output::Summary;

    use std::path::Path;
    use std::time::Duration;

    use super::{
        Borrowed, Report, a_configuration, devices, instance_root, lines_of, logins,
        postgres_clients, prober_doubts_itself, qemu_format, summary, taken, testable, whole,
    };

    #[test]
    fn a_report_is_written_whole_or_not_at_all() {
        let at = std::env::temp_dir().join(format!("atomos-whole-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at);
        std::fs::create_dir_all(&at).expect("a scratch directory");
        let report = at.join("report.xml");
        whole(&report, "<testsuites/>").expect("written");
        assert_eq!(
            std::fs::read_to_string(&report).expect("the report"),
            "<testsuites/>"
        );
        assert!(
            !at.join("report.xml.partial").exists(),
            "nothing half-written left"
        );
        assert!(whole(&at.join("absent/report.xml"), "<testsuites/>").is_err());
        std::fs::remove_dir_all(&at).expect("the scratch directory removed");
    }

    #[test]
    fn a_disk_is_handed_to_qemu_in_the_format_it_is_and_ids_a_line_each() {
        use atomos_image::read::Format;
        assert_eq!(
            [
                Format::Uki,
                Format::Qcow2,
                Format::Raw,
                Format::Vhd,
                Format::Vmdk
            ]
            .map(qemu_format),
            ["qcow2", "qcow2", "raw", "vpc", "vmdk"]
        );
        let ids = ["mounts:mounted/srv".to_owned(), "ssh:runs".to_owned()];
        assert_eq!(lines_of(ids.iter()), "mounts:mounted/srv\nssh:runs\n");
        assert_eq!(lines_of(std::iter::empty()), "");
        assert!(prober_doubts_itself(
            "TESTD answered 3\nTESTD failed testd:prober/clock\n"
        ));
        assert!(!prober_doubts_itself("TESTD answered 3\nTESTD passed\n"));
    }

    #[test]
    fn the_world_answers_what_its_neighbours_ask_of_it_once_and_certifies_their_servers() {
        // The desk behind the router: its clocks and its page, beside the
        // router's own world; the vault and the backup are the desk's own
        // test's to stand for, and a line the router's world has is its.
        let own = "resolver\t9.9.9.9\nclock\tptbtime1.ptb.de\n";
        let desk = "resolver\t9.9.9.9\nclock\tptbtime1.ptb.de\nclock\tsth1.nts.netnod.se\n\
                    page\tstatus.example.net\t443\t/health\t200\tall well\n\
                    gateway\tuplink\t198.51.100.1\nvault\thypervisor\n";
        let other = "clock\tsth1.nts.netnod.se\npage\tstatus.example.net\t8443\t/\t204\t\n";
        let (world, certified) = super::beside_worlds(own, [desk, other].into_iter());
        assert_eq!(
            world,
            "clock\tsth1.nts.netnod.se\npage\tstatus.example.net\t443\t/health\t200\tall well\n\
             gateway\tuplink\t198.51.100.1\npage\tstatus.example.net\t8443\t/\t204\t\n"
        );
        assert_eq!(certified, ["sth1.nts.netnod.se", "status.example.net"]);
        assert_eq!(
            super::beside_worlds(own, std::iter::empty()),
            (String::new(), Vec::new())
        );
    }

    #[test]
    fn a_report_is_its_format_and_the_file_it_goes_to() {
        assert_eq!(
            "junit=out/report.xml".parse(),
            Ok(Report::Junit("out/report.xml".into()))
        );
        for refused in ["junit", "junit=", "json=x.json", "report.xml"] {
            let said = refused.parse::<Report>().expect_err("refused");
            assert!(said.contains("junit=<file>"), "{refused}: {said}");
        }
    }

    #[test]
    fn the_instance_s_root_is_read_from_the_keys_directory_where_it_is() {
        // Q-198: none where there is no directory or no root in it; a root
        // that cannot be read is said, not taken for none.
        let at = std::env::temp_dir().join(format!("atomos-cli-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at);
        std::fs::create_dir_all(&at).expect("a writable temporary directory");
        assert_eq!(instance_root(None).expect("nothing to read"), None);
        assert_eq!(instance_root(Some(&at)).expect("nothing there"), None);
        let root = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        std::fs::write(at.join("ca-root.crt"), root).expect("written");
        assert_eq!(
            instance_root(Some(&at)).expect("read").as_deref(),
            Some(root)
        );
        let elsewhere = at.join("elsewhere");
        std::fs::create_dir_all(elsewhere.join("ca-root.crt")).expect("a directory");
        let said = instance_root(Some(&elsewhere)).expect_err("not a file");
        assert!(format!("{said:#}").contains("ca-root.crt"), "{said:#}");
        let _ = std::fs::remove_dir_all(&at);
    }

    #[test]
    fn a_configuration_is_told_from_an_image_by_what_it_is() {
        assert!(a_configuration(b"name: gw\ntarget: vm\n"));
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
    use crate::testing::report::{Answer, Claim};

    #[test]
    fn a_build_is_tested_where_this_machine_can_start_it_and_otherwise_said_untested() {
        // Q-185: a build asked for its test is built either way; where it
        // cannot be tested, it says so -- by its warning, naming why.
        let image = Path::new("gw.qcow2");
        assert_eq!(testable(Some(image), &[]), Ok(image));
        let lacking = ["/dev/kvm cannot be opened".to_owned()];
        let untested = testable(Some(image), &lacking).expect_err("not here");
        assert_eq!(untested.id(), "not-tested");
        assert!(
            untested.text.contains("gw.qcow2") && untested.text.contains("/dev/kvm"),
            "{}",
            untested.text
        );
        let nothing = testable(None, &[]).expect_err("nothing to start");
        assert_eq!(nothing.id(), "not-tested");
        assert!(nothing.text.contains("no file a machine starts from"));
    }

    fn claim(id: &str, answer: Answer) -> Claim {
        Claim {
            id: id.to_owned(),
            origin: "ssh.reachable_from:20".to_owned(),
            answer,
        }
    }

    #[test]
    fn what_did_not_hold_comes_first() {
        let claims = [
            claim("a:held", Answer::Held),
            claim(
                "b:failed",
                Answer::Failed("tcp/23 does not answer".to_owned()),
            ),
            claim("e:unasked", Answer::Unasked("about the raw".to_owned())),
            claim("f:unbuilt", Answer::Unbuilt("Q-130".to_owned())),
        ];
        let mut expected = Summary::new("Test FAILED");
        expected
            .row(["Image", "gw.efi"])
            .row([
                "Asked",
                "from inside, by its daemon, and from its 3 networks",
            ])
            .row(["Claims", "4"])
            .row(["Held", "1"])
            .row(["Failed", "1"])
            .row(["Not asked", "1"])
            .row(["Not built", "1"])
            .section("Failed")
            .row([
                "b:failed",
                "ssh.reachable_from:20",
                "tcp/23 does not answer",
            ])
            .section("Not asked")
            .row(["e:unasked", "ssh.reachable_from:20", "about the raw"])
            .section("Not built")
            .row(["f:unbuilt", "ssh.reachable_from:20", "Q-130"]);
        assert_eq!(summary("gw.efi", 3, &claims), expected);
    }

    #[test]
    fn a_test_where_everything_held_says_so_and_lists_nothing() {
        let mut expected = Summary::new("Test passed");
        expected
            .row(["Image", "gw.qcow2"])
            .row(["Asked", "from inside, by its daemon"])
            .row(["Claims", "1"])
            .row(["Held", "1"])
            .row(["Failed", "0"])
            .row(["Not asked", "0"])
            .row(["Not built", "0"]);
        assert_eq!(
            summary("gw.qcow2", 0, &[claim("a:held", Answer::Held)]),
            expected
        );
    }

    /// A gateway whose lab is a network of its own, with a camera whose key
    /// is `camera`'s public half -- and the claims its image carries.
    fn a_lab(camera: &str) -> (atomos_config::Config, String) {
        let config = atomos_config::parse(
            "gw.yaml",
            &format!(
                "name: gw\ndomain: office.example.com\nnetworks:\n  - name: uplink\n    role: \
                 consumer\n    address: dhcp\n    internet: exposed\n  - name: lab\n    role: \
                 provider\n    address: 10.98.0.1/24\ndns:\n  upstream: [9.9.9.9, \
                 149.112.112.112]\nwireguard:\n  - network: lab\n    port: 51822\n    peers:\n      \
                 - name: camera\n        address: 10.98.0.2\n        key: {camera}\nvault:\n  \
                 unlock: passphrase\n"
            ),
        )
        .expect("parses");
        let claims =
            atomos_config::expectations::wire::write(&atomos_config::expectations::derive(&config));
        (config, claims)
    }

    #[test]
    fn a_borrowed_device_is_stood_as_where_the_image_lets_its_key_in() {
        // Q-251: the camera's own file, its key the one the lab lets in. The
        // prober then joins as it as it joins as a device whose pair the build
        // made -- the same line -- and the test's own device is not needed.
        let camera = atomos_engine::material::WireGuardPair::made().expect("a pair");
        let (config, claims) = a_lab(camera.public());
        let world = atomos_config::expectations::wire::world_read(
            &atomos_config::expectations::wire::world(&config),
        )
        .expect("the world");
        let access = &config.wireguard[0];
        let at = std::env::temp_dir().join(format!("atomos-borrowed-{}", std::process::id()));
        std::fs::create_dir_all(&at).expect("a directory");
        let written = |name: &str, private: &str, peer: usize| {
            let file = at.join(name);
            let text = atomos_engine::peers::file(
                &config,
                access,
                &access.peers.value[peer],
                private,
                "c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=",
            )
            .expect("a file");
            std::fs::write(&file, text).expect("written");
            file
        };
        let own = written("camera.conf", camera.private(), 0);
        let lent = |file: &Path| -> anyhow::Result<Option<String>> {
            devices(
                (None, None),
                (&world.tunnels, &claims),
                &[format!("lab/camera={}", file.display())
                    .parse::<Borrowed>()
                    .expect("a device's file")],
            )
        };
        let line = lent(&own).expect("lent").expect("a line");
        assert_eq!(
            line,
            format!(
                "lab\tcamera\t10.98.0.2\t{}\tc2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=\t\
                 51822\t10.98.0.0/24\n",
                camera.private()
            )
        );
        // Another key the lab does not let in, said before anything boots.
        let other = atomos_engine::material::WireGuardPair::made().expect("a pair");
        let stranger = written("stranger.conf", other.private(), 0);
        let refused = format!("{:#}", lent(&stranger).expect_err("refused"));
        assert!(
            refused.contains("not the one the image lets in"),
            "{refused}"
        );
        // The camera's key at another address, which the lab routes to
        // nobody.
        let moved = at.join("moved.conf");
        std::fs::write(
            &moved,
            std::fs::read_to_string(&own)
                .expect("the file")
                .replace("Address = 10.98.0.2/32", "Address = 10.98.0.9/32"),
        )
        .expect("written");
        let refused = format!("{:#}", lent(&moved).expect_err("refused"));
        assert!(refused.contains("its address is 10.98.0.9"), "{refused}");
        // A device the image does not know, a network that is no tunnel, a
        // file that is none.
        for (borrowed, said) in [
            (
                format!("lab/printer={}", own.display()),
                "lets in no device",
            ),
            (format!("uplink/camera={}", own.display()), "no network"),
            ("lab/camera=/nowhere/camera.conf".to_owned(), "reading it"),
        ] {
            let refused = devices(
                (None, None),
                (&world.tunnels, &claims),
                &[borrowed.parse::<Borrowed>().expect("a device's file")],
            )
            .expect_err("refused");
            assert!(
                format!("{refused:#}").contains(said),
                "{borrowed}: {refused:#}"
            );
        }
        for written in [
            "lab=camera.conf",
            "/camera=camera.conf",
            "lab/camera=",
            "camera",
        ] {
            assert!(written.parse::<Borrowed>().is_err(), "{written}");
        }
        let _ = std::fs::remove_dir_all(at);
    }

    #[test]
    fn the_keys_the_build_made_the_accounts_are_handed_and_nothing_else() {
        // Q-159: each account's private half, which the prober logs in with,
        // escaped as a claim's field; not its public half, and nothing else
        // the directory holds.
        let keys = std::env::temp_dir().join(format!("atomos-logins-{}", std::process::id()));
        std::fs::create_dir_all(&keys).expect("a directory");
        for (name, text) in [
            (
                "ssh-root",
                "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\n-----END OPENSSH PRIVATE KEY-----\n",
            ),
            ("ssh-root.pub", "ssh-ed25519 AAAA root@kept\n"),
            ("wireguard-vpn.pub", "c2VydmVy\n"),
            ("ca-root.crt", "-----BEGIN CERTIFICATE-----\n"),
        ] {
            std::fs::write(keys.join(name), text).expect("written");
        }
        assert_eq!(
            logins(Some(&keys)).expect("read"),
            Some(
                "root\t-----BEGIN OPENSSH PRIVATE KEY-----\\nb3Bl\\n-----END OPENSSH PRIVATE \
                 KEY-----\\n\n"
                    .to_owned()
            )
        );
        assert_eq!(logins(None).expect("nothing to read"), None);
        let _ = std::fs::remove_dir_all(keys);
    }

    #[test]
    fn each_claim_is_counted_once_as_it_is_first_told() {
        // Round 15's 3.2: each claim told with how many of how many it is,
        // once -- a line the journal says again is no claim more, and a claim
        // answered again, differently, is told again but not counted again.
        let output = atomos_output::Output::new(false);
        let counting = super::Counting::said(&output, 3);
        let mut telling =
            super::Telling::new(&output, |line: &str| super::answer_told(line, "TESTD "))
                .counted(&counting);
        telling.heard("TESTD ok a:one [a:1]\nTESTD ok a:two [a:2]\nTESTD ok a:one [a:1]\n");
        assert_eq!(counting.told.get(), 2);
        telling.heard(
            "TESTD ok a:one [a:1]\nTESTD ok a:two [a:2]\nTESTD ok a:one [a:1]\nTESTD failed \
             a:two [a:2]\tno\nTESTD ok a:three [a:3]\n",
        );
        assert_eq!(counting.told.get(), 3);
    }

    #[test]
    fn each_claim_broken_is_counted_once_wherever_it_was_broken() {
        // The breaking run counts what the prober broke from the networks
        // and what the image broke inside as one: each once, as it is told.
        let output = atomos_output::Output::new(false);
        let counting = super::Counting::saying(&output, 3, "broken");
        assert_eq!(counting.next("a:one [a:1]"), "a:one [a:1] 1 of 3");
        let mut telling = super::Telling::new(&output, super::broken_told).counted(&counting);
        telling.heard(
            "TESTD broken failed a:two [a:2]\nTESTD broken held a:three [a:3]\tit held\n\
             TESTD broken failed a:two [a:2]\n",
        );
        assert_eq!(counting.told.get(), 3);
    }

    #[test]
    fn a_postgresql_client_is_issued_a_certificate_only_from_a_vault_the_test_opens() {
        // Q-264: nothing where no claim connects as a client; where one does,
        // a vault the test does not open is said, with the image.
        assert_eq!(
            postgres_clients("id\tL4\to:-\tport-open\tlan\tlan\ttcp/22\n", None, "gw")
                .expect("nothing to issue"),
            None
        );
        let claims = "postgres:reached/reporting/lan\tL4\to:-\tpostgres-connects\tlan\t\
                      gw.office.example.com\tlan\t5432\treporting\tnotes\n";
        let refused = postgres_clients(claims, None, "gw").expect_err("no vault to issue from");
        assert!(
            refused
                .to_string()
                .starts_with("gw's PostgreSQL is reached"),
            "{refused}"
        );
    }

    #[test]
    fn a_second_test_waits_for_the_prober_the_first_is_building_and_says_so() {
        let at = std::env::temp_dir().join(format!("atomos-prober-lock-{}", std::process::id()));
        std::fs::create_dir_all(&at).expect("a directory");
        let lock = at.join("prober.lock");
        let first = taken(&lock, || panic!("nobody had it")).expect("taken");
        let (told, heard) = std::sync::mpsc::channel();
        let second = std::thread::spawn({
            let lock = lock.clone();
            move || {
                let waited = std::cell::Cell::new(false);
                let held = taken(&lock, || waited.set(true)).expect("taken after the first");
                told.send(()).expect("heard");
                drop(held);
                waited.get()
            }
        });
        assert!(
            heard.recv_timeout(Duration::from_millis(300)).is_err(),
            "the second took it while the first held it"
        );
        drop(first);
        heard
            .recv_timeout(Duration::from_secs(10))
            .expect("the second took it once the first let go");
        assert!(
            second.join().expect("joined"),
            "the second waited without saying so"
        );
        let _ = std::fs::remove_dir_all(at);
    }
}
