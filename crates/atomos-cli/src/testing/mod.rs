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

mod plan;
mod qemu;
mod report;

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use atomos_config::warnings::{self, Warning};
use atomos_image::read::{self, Format};
use atomos_image::uki::{self, Section};
use atomos_output::{Output, Summary};

use self::report::{Answer, Claim};
use crate::build::Afterwards;
use crate::{Wanted, Where};

/// What the command line said, beyond the image.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Asked<'a> {
    /// The image's memory, in mebibytes, where the command line says.
    pub(crate) memory: Option<u64>,
    /// Where the prober is built and kept, and the runs' files.
    pub(crate) cache: Option<&'a PathBuf>,
    /// The init and the daemon the prober is built with.
    pub(crate) init: Option<&'a PathBuf>,
    pub(crate) testd: Option<&'a PathBuf>,
}

/// The prober's configuration, compiled into this program: the machine at
/// the other end of every wire is the same wherever it is built.
const PROBER: &str = include_str!("prober.atomos.yaml");

/// The prober's memory: Debian, nmap, and a namespace per wire.
const PROBER_MEMORY: u64 = 1536;

/// How long the prober has to stand on its wires once started, the image to
/// answer its own claims once started, and the prober to ask the rest once
/// the image is up: each several times what a boot on a busy machine takes.
const STANDING: Duration = Duration::from_mins(5);
const ANSWERING: Duration = Duration::from_mins(10);
const PROBING: Duration = Duration::from_mins(15);

/// What an image carries that a test asks with.
struct Carried {
    image: read::Image,
    claims: String,
    networks: String,
    world: String,
    /// Whether a daemon in it answers what is asked from inside.
    tested: bool,
    wires: Vec<plan::Wire>,
}

/// Test the image at `path`.
///
/// # Errors
///
/// What this machine lacks to start one, an image that cannot be read or
/// wired, a machine that does not start or answer -- and, once everything
/// was asked, a claim that does not hold.
pub(crate) fn test(path: &Path, asked: &Asked<'_>, output: &Output) -> Result<()> {
    let missing = qemu::missing();
    if !missing.is_empty() {
        bail!(
            "this machine cannot start the machines a test needs:\n  {}",
            missing.join("\n  ")
        );
    }
    let display = path.display().to_string();
    let mut carried = carried(path)?;
    let wired = !carried.wires.is_empty();
    let root = crate::cache_root(asked.cache)?;
    // An image that ships is tested as the image made from it for a test:
    // its root, its kernel, everything it carries, with the daemon laid over
    // it (Q-184). One fitted for a test already is booted as it is.
    let fitted = if carried.tested {
        None
    } else {
        let testd = crate::shipped_program(asked.testd, "atomos-testd")?;
        carried.tested = true;
        Some(fitted_for_a_test(&root, &carried.image.uki, &testd)?)
    };
    let prober_disk = if wired {
        Some(prober(&root, asked, output)?)
    } else {
        None
    };

    let run = workspace(&root)?;
    // The test image's UKI, wrapped in a disk of its own -- and, for an image
    // that is a disk, that disk beside it, with its pools.
    let (disk, started_from) = match (carried.image.format, &fitted) {
        (Format::Uki, Some(fitted)) => (around(&run, fitted)?, None),
        (Format::Uki, None) => (around(&run, &carried.image.uki)?, None),
        (_, Some(fitted)) => (path.to_owned(), Some(around(&run, fitted)?)),
        (_, None) => (path.to_owned(), None),
    };
    let (image, prober) = machines(
        &carried,
        &run,
        (&disk, started_from.as_deref()),
        prober_disk.as_deref(),
        asked.memory,
    )
    .map_err(|why| anyhow!("{display}: {why}"))?;
    let (image_said, prober_said) =
        asked_by_both(output, &display, &carried, &run, &image, prober.as_ref())?;

    let claims = report::answers(
        &carried.claims,
        image_said.as_deref(),
        &prober_said,
        artefact(carried.image.format),
    );
    let failed = claims
        .iter()
        .filter(|claim| matches!(claim.answer, Answer::Failed(_)))
        .count();
    output.summary(&summary(
        &display,
        carried.tested,
        plan::networks(&carried.wires),
        &claims,
    ));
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
    std::fs::remove_dir_all(&run)
        .with_context(|| format!("removing {}, which the test is done with", run.display()))
}

/// The image under test, booted from `disk` with a card on each wire, and
/// the prober booted from its own, with a card on the other end of each and
/// the image's claims, networks, world and wires handed to it.
fn machines<'a>(
    carried: &'a Carried,
    run: &Path,
    (disk, started_from): (&'a Path, Option<&'a Path>),
    prober_disk: Option<&'a Path>,
    memory: Option<u64>,
) -> Result<(qemu::Machine<'a>, Option<qemu::Machine<'a>>)> {
    let wire = |index: usize| run.join(format!("wire{index}.sock"));
    let image = qemu::Machine {
        name: "image",
        disk,
        format: qemu_format(carried.image.format),
        disk_slot: plan::disk_slot(&carried.wires).map_err(|why| anyhow!(why))?,
        memory: memory.unwrap_or_else(|| plan::memory(carried.image.uki.len() as u64)),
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
                wire: wire(index),
                listens: false,
            })
            .collect(),
        handed: Vec::new(),
        started_from,
    };
    let prober = match prober_disk {
        Some(disk) => Some(qemu::Machine {
            name: "prober",
            disk,
            format: "qcow2",
            disk_slot: 0x02,
            memory: PROBER_MEMORY,
            cards: carried
                .wires
                .iter()
                .enumerate()
                .map(|(index, on)| qemu::Card {
                    address: on.prober.clone(),
                    slot: None,
                    wire: wire(index),
                    listens: true,
                })
                .collect(),
            handed: handed(run, carried)?,
            started_from: None,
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
    display: &str,
    carried: &Carried,
    run: &Path,
    image: &qemu::Machine<'_>,
    prober: Option<&qemu::Machine<'_>>,
) -> Result<(Option<String>, String)> {
    let route = output.route(format!("Test {display}"));
    let standing = prober.map(|_| {
        route.add(format!(
            "Start the prober on {} wire{}",
            carried.wires.len(),
            if carried.wires.len() == 1 { "" } else { "s" }
        ))
    });
    let starting = route.add(format!("Start {display}"));
    let answering = carried
        .tested
        .then(|| route.add("Wait for its answers to what is asked from inside"));
    let probing = prober.map(|_| route.add("Wait for the prober's answers from every network"));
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
    let image_said = match answering {
        Some(step) => Some(route.run(step, || {
            last_said(
                &mut running,
                display,
                "the summary of its answers",
                ANSWERING,
                "TESTD ",
                |said| report::summed_up(said, "TESTD "),
            )
        })?),
        None => None,
    };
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
    Ok((image_said, prober_said))
}

/// Wait until a machine's daemon has said what `done` looks for -- or that it
/// can ask nothing, which ends what it says as surely and is an error.
fn last_said(
    running: &mut qemu::Running,
    machine: &str,
    waiting_for: &str,
    patience: Duration,
    prefix: &str,
    done: impl Fn(&str) -> bool,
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
    let tested = atomos_engine::deliver::fitted_for_a_test(cmdline.trim_end_matches(['\0', '\n']));
    let bindings = atomos_config::expectations::wire::bindings(&networks)
        .map_err(|why| anyhow!("{display}: its networks, {why}"))?;
    let wires = plan::wires(&bindings).map_err(|why| anyhow!("{display}: {why}"))?;
    Ok(Carried {
        image,
        claims,
        networks,
        world,
        tested,
        wires,
    })
}

/// The prober, built from [`PROBER`] into `prober/` under the cache: quick
/// once its steps are kept, like any build. Its disk.
fn prober(root: &Path, asked: &Asked<'_>, output: &Output) -> Result<PathBuf> {
    let at = root.join("prober");
    std::fs::create_dir_all(&at).with_context(|| format!("creating {}", at.display()))?;
    let config = at.join("prober.atomos.yaml");
    if std::fs::read_to_string(&config).ok().as_deref() != Some(PROBER) {
        std::fs::write(&config, PROBER).with_context(|| {
            format!("writing the prober's configuration to {}", config.display())
        })?;
    }
    let named = at.join("prober");
    crate::build::build(
        &config,
        &Where {
            output: Some(&named),
            init: asked.init,
            keyring: None,
            dyndns: None,
            cache: asked.cache,
            keys: None,
            settings: None,
        },
        false,
        Wanted::ATest(asked.testd),
        output,
        Afterwards::Untold,
    )
    .context("building the prober")?;
    Ok(at.join("prober.qcow2"))
}

/// A directory for this run's files -- the firmware's variables, the serial
/// logs, the wires -- that only this user can open: a wire is a socket, and
/// whoever can open it is on the network.
fn workspace(root: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt as _;
    let runs = root.join("test");
    std::fs::create_dir_all(&runs).with_context(|| format!("creating {}", runs.display()))?;
    let run = runs.join(std::process::id().to_string());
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

/// A disk around a UKI, for a UKI handed in on its own: an ESP with it where
/// the firmware looks, written by the build's own disk writer.
fn around(run: &Path, uki: &[u8]) -> Result<PathBuf> {
    use atomos_image::disk::{self, Layout};
    use atomos_image::gpt::Guid;
    let path = run.join("image.qcow2");
    let mut file =
        std::fs::File::create(&path).with_context(|| format!("creating {}", path.display()))?;
    disk::write(
        &Layout {
            guid: Guid::from_bytes(*b"atomos test disk"),
            esp: Guid::from_bytes(*b"atomos test esp "),
            uki,
            data: Vec::new(),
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
    let fitted = atomos_engine::deliver::tested(shipped, testd)
        .context("making the image a test boots from the one that ships")?;
    // Whole or not at all: a test image cut short by a full disk would be
    // taken for one the next time.
    let partial = directory.join(format!("{digest}-{daemon}.efi.partial"));
    std::fs::write(&partial, &fitted)
        .and_then(|()| std::fs::rename(&partial, &path))
        .with_context(|| format!("keeping the test image in {}", path.display()))?;
    Ok(fitted)
}

/// The files the prober is handed: the image's claims, networks and world,
/// and which of its cards is on which wire.
fn handed(run: &Path, carried: &Carried) -> Result<Vec<(&'static str, PathBuf)>> {
    [
        ("claims", carried.claims.clone()),
        ("networks", carried.networks.clone()),
        ("world", carried.world.clone()),
        ("wires", plan::for_the_prober(&carried.wires)),
    ]
    .into_iter()
    .map(|(name, text)| {
        let file = run.join(name);
        std::fs::write(&file, text).with_context(|| format!("writing {}", file.display()))?;
        Ok((name, file))
    })
    .collect()
}

/// What a configuration's `output` calls a file of this format.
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
fn summary(display: &str, tested: bool, networks: usize, claims: &[Claim]) -> Summary {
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
        &match (tested, networks) {
            (true, 0) => "from inside, by its daemon".to_owned(),
            (true, wires) => format!("from inside, by its daemon, and from its {wires} networks"),
            (false, wires) => format!(
                "from its {wires} networks only: it was built without --test, so nothing asks \
                 from inside"
            ),
        },
    ]);
    summary.row(["Claims", &claims.len().to_string()]);
    summary.row([
        "Held",
        &count(|answer| matches!(answer, Answer::Held)).to_string(),
    ]);
    summary.row(["Failed", &failed.to_string()]);
    let inside = count(|answer| matches!(answer, Answer::Inside));
    let unasked = count(|answer| matches!(answer, Answer::Unasked(_)));
    let unbuilt = count(|answer| matches!(answer, Answer::Unbuilt(_)));
    summary.row(["Not asked", &(unasked + inside).to_string()]);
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
    if unasked + inside > 0 {
        summary.section("Not asked");
        listed(&mut summary, |answer| match answer {
            Answer::Unasked(why) => Some(why),
            _ => None,
        });
        // Every claim asked from inside an image with nothing inside to ask
        // it, in one line rather than one each: the reason is the same for
        // all of them.
        if inside > 0 {
            summary.row([
                format!("{inside} claims"),
                String::new(),
                "asked from inside the machine, and an image built without --test has no \
                 daemon to ask them: build it with --test to ask them too"
                    .to_owned(),
            ]);
        }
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

    use super::summary;
    use crate::testing::report::{Answer, Claim};

    fn claim(id: &str, answer: Answer) -> Claim {
        Claim {
            id: id.to_owned(),
            origin: "ssh.reachable_from:20".to_owned(),
            answer,
        }
    }

    #[test]
    fn what_did_not_hold_comes_first_and_what_nothing_could_ask_is_one_line() {
        let claims = [
            claim("a:held", Answer::Held),
            claim(
                "b:failed",
                Answer::Failed("tcp/23 does not answer".to_owned()),
            ),
            claim("c:inside", Answer::Inside),
            claim("d:inside", Answer::Inside),
            claim("e:unasked", Answer::Unasked("about the raw".to_owned())),
            claim("f:unbuilt", Answer::Unbuilt("Q-130".to_owned())),
        ];
        let mut expected = Summary::new("Test FAILED");
        expected
            .row(["Image", "gw.efi"])
            .row([
                "Asked",
                "from its 3 networks only: it was built without --test, so nothing asks from \
                 inside",
            ])
            .row(["Claims", "6"])
            .row(["Held", "1"])
            .row(["Failed", "1"])
            .row(["Not asked", "3"])
            .row(["Not built", "1"])
            .section("Failed")
            .row([
                "b:failed",
                "ssh.reachable_from:20",
                "tcp/23 does not answer",
            ])
            .section("Not asked")
            .row(["e:unasked", "ssh.reachable_from:20", "about the raw"])
            .row([
                "2 claims",
                "",
                "asked from inside the machine, and an image built without --test has no \
                 daemon to ask them: build it with --test to ask them too",
            ])
            .section("Not built")
            .row(["f:unbuilt", "ssh.reachable_from:20", "Q-130"]);
        assert_eq!(summary("gw.efi", false, 3, &claims), expected);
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
            summary("gw.qcow2", true, 0, &[claim("a:held", Answer::Held)]),
            expected
        );
    }
}
