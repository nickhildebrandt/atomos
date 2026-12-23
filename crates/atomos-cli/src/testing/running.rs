// SPDX-License-Identifier: Apache-2.0

//! One test of an image: whether it can be tested as asked, its boot beside the
//! prober and what the run answers itself, the claims it leaves out or does not
//! break, and the breaking run after it.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Error, anyhow, bail};
use atomos_config::expectations::traffic;
use atomos_config::warnings::{self, Warning};
use atomos_output::Output;

use super::booting::asked_by_both;
use super::breaking::{broken_by, broken_summary, verdict};
use super::building::{CONSOLES, finished, prober};
use super::connections::Windows;
use super::disturbing::{Disturbance, Disturbed};
use super::handing::{copied, devices, instance_root, logins, stood_for};
use super::measuring::{recorded, services};
use super::record::{Phase, Recorder};
use super::report::Answer;
use super::summary::summary;
use super::{
    Asked, Beside, Boot, Carried, Declared, Neighbour, disturbing, enrolling, leaving, plan,
    prober_doubts_itself, qemu, report,
};
use crate::command_line::arguments::LeftOut;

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

/// Whether the image can be tested as asked, beside its `neighbours` on
/// `clock`: an end of a link between sites claims the link carries, which
/// only the other end booted beside it answers (Q-274) -- tested alone, with
/// no machine of its project beside it, it cannot be; and the machines
/// booted together keep one time ([`one_time`]).
fn can_be_tested(
    display: &str,
    carried: &Carried,
    (neighbours, clock): (&[Neighbour], qemu::Clock),
) -> Result<(), Error> {
    if let Some(link) = carried
        .claims
        .iter()
        .find_map(|claim| claim.id.strip_prefix("links:carries/"))
        .filter(|_| neighbours.is_empty())
    {
        bail!(
            "{display} is an end of the link {link:?}, whose other end only its project's \
             test boots beside it: test the machine as a machine of its project"
        );
    }
    let beside: Vec<&str> = neighbours
        .iter()
        .map(|beside| beside.name.as_str())
        .collect();
    one_time(display, &beside, clock)
}

/// That the machine `display` and the machines booted beside it, named
/// `neighbours`, keep one time on `clock`. On the virtual clock each QEMU
/// races on a clock of its own -- leaping to its next timer whenever it
/// idles, lagging while it works (measurement 0120) -- so two machines that
/// talk to each other keep no time together: a neighbour's waits for an
/// answer pass in a moment of the host's, and what one issues for an hour
/// has ended for the other before it began (the eight-hour router,
/// open-reds dc3e7067f8; the coordinator's ruling of 2026-12-31). The
/// virtual clock is a machine's alone; the prober, which stands for the
/// world, keeps the machine's time already (decision 0132).
fn one_time(display: &str, neighbours: &[&str], clock: qemu::Clock) -> Result<(), Error> {
    if clock == qemu::Clock::Virtual && !neighbours.is_empty() {
        bail!(
            "ATOMOS_TEST_CLOCK=virtual would race {display} on a clock of its own and {} beside \
             it on clocks of theirs: machines that talk to each other share one time, which \
             machines racing on clocks of their own never keep -- a neighbour's waits for an \
             answer pass in a moment, and what one issues for an hour has ended for the other \
             before it began. Test it on the real clock, which every machine of a test shares \
             (ATOMOS_TEST_CLOCK=real, or none), or on the virtual clock a machine with no \
             neighbour",
            neighbours.join(", ")
        );
    }
    Ok(())
}

/// The stand-in for atomos Setup, where the machine -- its vault's way is
/// `way`, its claims `carried`'s -- or a neighbour needs one: where its
/// vault opens at boot, the program that installs the device's own key at
/// the first start (decision 0258 as amended 2026-12-27); where it takes
/// updates, the one that defines atomos's NV indices before the minimum is
/// read (decision 0094 as amended 2026-12-26). Found as every program of
/// atomos's is; none where no machine the test boots needs it.
fn stand_in(
    asked: &Asked<'_>,
    (way, carried): (Option<atomos_config::schema::vault::Unlock>, &Carried),
) -> Result<Option<Vec<u8>>, Error> {
    let needs = |way, claims: &[atomos_test_world::claim::Claim]| {
        atomos_test_image::fitting::stands_in_for_setup(way)
            || atomos_test_image::fitting::takes_updates(claims)
    };
    let neighbours = asked.neighbours.iter();
    sealing(
        asked.building.programs,
        needs(way, &carried.claims)
            || neighbours
                .map(|neighbour| &neighbour.carried)
                .any(|carried| needs(carried.vault, &carried.claims)),
    )
}

/// The stand-in -- from the directory of atomos's programs, `programs` --
/// where a test stands in for atomos Setup for a machine it boots, as
/// `needed` says. None where it stands in for none, nothing read.
fn sealing(
    programs: crate::shipped::Directory<'_>,
    needed: bool,
) -> Result<Option<Vec<u8>>, Error> {
    needed
        .then(|| programs.program(&atomos_programs::TEST_SETUP))
        .transpose()
}

/// Test the image at `path`, called `display`, with what it `carried`: booted
/// beside the prober in `run`, every claim asked and summed up, a failure
/// where one did not hold, and the breaking run after it where it breaks --
/// each phase taken into the run's record as it is answered, where a report
/// is asked for, and what stopped the test where no claim of the record says
/// why -- a machine that did not start, a breaking boot that ended midway --
/// taken in as a fault of the machine's. The machines' consoles are kept
/// where the caller names a directory for them ([`CONSOLES`]), passed or
/// failed, and the run's files taken away where it passed.
pub(super) fn tested(
    (path, display): (&Path, &str),
    carried: &Carried,
    run: &Path,
    asked: &Asked<'_>,
    output: &Output,
) -> Result<(), Error> {
    let subject = Declared::subject(asked.declared, asked.found.named, (path, display), run);
    let recorder = Recorder::new(asked.recording, subject, &carried.claims);
    let tested = asked_and_recorded((path, display), carried, run, (asked, &recorder), output);
    recorder.ended(finished(run, tested, std::env::var_os(CONSOLES)))
}

/// [`tested`], each phase's entries taken into the record by `recorder` as
/// they are answered.
fn asked_and_recorded(
    (path, display): (&Path, &str),
    carried: &Carried,
    run: &Path,
    (asked, recorder): (&Asked<'_>, &Recorder<'_>),
    output: &Output,
) -> Result<(), Error> {
    let display = display.to_owned();
    can_be_tested(
        &display,
        carried,
        (asked.neighbours, qemu::Clock::under_test()),
    )?;
    let breaking = breaks(asked, carried, &display, output);
    let enrolled = enrolling::told(asked.project_keys, (&display, carried), output)?;
    let root = crate::program::cache_root(asked.building.cache)?;
    let testd = asked.building.programs.program(&atomos_programs::TESTD)?;
    let every = Disturbance::chosen(asked.left_out, carried.world_beside(asked.neighbours)?);
    let (disturbing, restarting) = Disturbance::measurable(every, asked.measured.is_some());
    let ((left, left_ids), unbroken) = chosen(asked, carried, &display)?;
    let capture = capturing(carried, &left);
    // The copy of its vault the image opens instead of the operator's -- or,
    // fitted for a test already, the vault it carries -- made before
    // anything that takes minutes: its passphrase is asked for. One fitted
    // already carries its stand-in for atomos Setup.
    let shadow = copied(asked, carried, (&display, output))?;
    let made_here = shadow.as_ref().filter(|_| !carried.fitted);
    let setup = stand_in(asked, (made_here.map(|shadow| shadow.way), carried))?;
    let prober = (!carried.wires.is_empty())
        .then(|| prober(&root, asked, &testd, output))
        .transpose()?;
    let authority = instance_root(asked.root)?;
    let networks = (carried.tunnels.as_slice(), carried.claims.as_slice());
    let devices = devices(
        (asked.building.keys, asked.root),
        networks,
        asked.borrowed,
        shadow.as_ref(),
    )?;
    let logins = logins(asked.building.keys)?;
    let stood = stood_for(carried, shadow.as_ref(), &display)?;
    // The files its tests place, read from the project before anything
    // boots, and said (roadmap M3.151).
    let laid = super::fixtures::noted(&carried.world, asked.sources, (&display, output))?;
    let made = Made {
        root: &root,
        testd: carried.daemon(&testd, &laid, services(asked.measured)),
        shadow: shadow.as_ref(),
        setup: setup.as_deref(),
        prober: prober.as_ref(),
        keys: (authority.as_deref(), devices.as_deref(), logins.as_deref()),
        stood: &stood,
        enrolled: &enrolled,
        capture,
    };
    // The claims left out, each by its id, and those left unbroken.
    let ids = (left_ids.as_str(), &unbroken);
    let boot = boot((path, &display, carried), asked, &made, ids);

    let mut windows = Windows::of(run, carried.wires.len(), capture);
    let ((image_said, prober_said, disturbed, answers), images) =
        boot.booted(run, (false, None), |image, prober, beside, begun| {
            let said = asked_by_both(
                output,
                (&display, &disturbing, &left, asked.measured),
                carried,
                (run, &mut windows),
                (image, prober),
                beside,
                recorder.listening(Phase::First),
            )?;
            Ok((said, begun.images))
        })?;
    // Each test of steps in a world of its own (decision 0277 §3): its
    // checks' lines read with the rest, and what the run answers itself --
    // each world of the main world's machines held to the main world's
    // record of them and of what both said here.
    let main = super::steps::Main::new(images, (&image_said, &prober_said));
    let stepped = super::steps::asked(output, (&boot, &main), run, (&left, breaking))?;
    let here = answered_here(carried, run, capture)?;
    let mut claims = stepped.answers(&carried.claims, (&image_said, &prober_said), (&left, here));
    told(&mut claims, carried, run, &display)?;
    let first = recorder.first(&claims)?;
    let failed = claims
        .iter()
        .filter(|claim| matches!(claim.answer, Answer::Failed(_) | Answer::Unjudged(_)))
        .count();
    output.summary(&summary(&display, plan::networks(&carried.wires), &claims));
    // Whether every claim held or not: what the run saw of the surface is
    // taken into the record -- a claim that does not hold said before a
    // record that could not be written -- and in a coverage run what of
    // its services' code ran, which holds nothing back (F1 (b)).
    let host = carried.host_name();
    let measured = (asked.measured, answers.as_slice(), restarting.as_slice());
    let seen = seen((&display, carried), &windows, recorder, output);
    let machine = (display.as_str(), host.as_deref());
    let seen = seen.and(recorded(measured, machine, recorder, output));
    if prober_doubts_itself(&prober_said) {
        crate::reading::warn(output, &doubting(run));
    }
    if failed > 0 {
        bail!(
            "{failed} of {} claims about {display} do not hold; what both machines said is \
             kept in {}",
            claims.len(),
            run.display()
        );
    }
    recorder.add(disturbing::after_each(
        &disturbed,
        &recorder.subject,
        &first,
    ))?;
    seen?;
    came_back(output, &display, &disturbed, run)?;
    if breaking {
        broke(output, (&boot, recorder), run, (&prober_said, &stepped))?;
    }
    Ok(())
}

/// What a boot of the image is made from before it starts, beside what was
/// asked.
struct Made<'a> {
    /// The cache's root.
    root: &'a Path,
    /// The daemon laid over it, the files its tests place, and in a coverage
    /// run the services it measures.
    testd: super::fixtures::Daemon<'a>,
    /// The copy of its vault it opens.
    shadow: Option<&'a super::Shadow>,
    /// The stand-in for atomos Setup that seals a vault a TPM opens.
    setup: Option<&'a [u8]>,
    /// The prober.
    prober: Option<&'a super::building::Prober>,
    /// What the prober is handed from the keys directory: the instance's
    /// root, the devices, and the logins.
    keys: (Option<&'a str>, Option<&'a str>, Option<&'a str>),
    /// What of the world the prober stands for.
    stood: &'a super::handing::Stood,
    /// The firmware that trusts its db key, and the run's own key.
    enrolled: &'a enrolling::Enrolled,
    /// Whether the run keeps what crossed the wires.
    capture: bool,
}

/// The boot of the image at `path`, called `display`, with what it
/// `carried`: what was `made` for it handed on as made -- its vault's copy
/// and Setup's stand-in among them --, and the claims left
/// out handed to both machines only where there are any, and the claims
/// left unbroken kept for the run's own breaking.
fn boot<'a>(
    (path, display, carried): (&'a Path, &'a str, &'a Carried),
    asked: &Asked<'a>,
    made: &Made<'a>,
    (left_ids, unbroken): (&'a str, &'a BTreeMap<String, String>),
) -> Boot<'a> {
    let (authority, devices, logins) = made.keys;
    Boot {
        path,
        display,
        carried,
        root: made.root,
        testd: made.testd,
        shadow: made.shadow,
        setup: made.setup,
        prober: made.prober,
        keys: Beside {
            authority,
            devices,
            logins,
            stood: Some(made.stood),
            left_out: (!left_ids.is_empty()).then_some(left_ids),
            warn: asked.warn,
            ..Beside::default()
        },
        unbroken,
        enrolled: made.enrolled,
        memory: asked.memory,
        capture: made.capture,
        neighbours: asked.neighbours,
        found: asked.found,
        kept: super::Kept::began(),
    }
}

/// The claim the run answers itself, of what crossed the wires (round 14's
/// security scan): neither daemon sees them.
pub(super) const WIRES: &str = traffic::CLAIM;

/// What the run of `display` saw of the surface its configuration
/// declares -- the connections each of its ports took while a test of the
/// project's was asked, read from the captures before a run that passes
/// takes them away -- taken into the coverage record by `recorder`, where
/// one is asked for; said where the run kept no capture, or the machine
/// makes its name at boot.
fn seen(
    (display, carried): (&str, &Carried),
    windows: &Windows,
    recorder: &Recorder<'_>,
    output: &Output,
) -> Result<(), Error> {
    if !recorder.surveys() {
        return Ok(());
    }
    if !windows.kept() {
        output.note(&format!(
            "{display}: the run kept no capture of its cards, so the coverage record holds \
             nothing it saw of them"
        ));
    }
    let Some(machine) = carried.host_name() else {
        output.note(&format!(
            "{display} is a class's device, which makes its name at boot: the coverage record \
             holds nothing of it, as `atomos coverage show` finds a machine there by its name"
        ));
        return Ok(());
    };
    let connections = windows.connections(&machine, &carried.wires, &carried.networks)?;
    recorder.connected(connections)
}

/// The warning that the prober of the run in `run` doubts itself: its
/// claims about itself did not all hold, so what it answered may be wrong
/// too, and its serial log says what it said.
fn doubting(run: &Path) -> Warning {
    Warning::new(
        &warnings::PROBER_DOUBTS_ITSELF,
        format!(
            "the prober's claims about itself did not all hold, so what it answered may be wrong \
             too: what it said is in {}",
            run.join("prober.serial.log").display()
        ),
    )
}

/// Whether the run keeps every frame of the image's cards, in its first
/// boot: where the image claims what crosses them is encrypted, the claim is
/// not left out, and there are wires.
fn capturing(carried: &Carried, left: &BTreeMap<String, String>) -> bool {
    !carried.wires.is_empty()
        && !left.contains_key(WIRES)
        && carried.claims.iter().any(|claim| claim.id == WIRES)
}

/// What the run answers itself: what crossed the wires, from the captures
/// in `run` of the image's cards -- held where the machine said nothing in
/// the clear it should not have, else what it said.
fn answered_here(
    carried: &Carried,
    run: &Path,
    captured: bool,
) -> Result<BTreeMap<String, Answer>, Error> {
    if !captured {
        return Ok(BTreeMap::new());
    }
    let mut cards = Vec::with_capacity(carried.wires.len());
    for (index, wire) in carried.wires.iter().enumerate() {
        let file = run.join(format!("card{index}.pcap"));
        let capture =
            std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
        cards.push((machine_on(wire, &carried.radios), capture));
    }
    // Every verdict kept beside the captures: what was encrypted, which rows
    // let what pass in the clear, and what was found.
    let answered = traffic::answered(&cards, &carried.claims)?;
    std::fs::write(run.join("traffic.txt"), &answered.record).context("writing traffic.txt")?;
    let answer = if answered.findings.is_empty() {
        Answer::Held
    } else {
        Answer::Failed(answered.findings.join("; "))
    };
    Ok(BTreeMap::from([(WIRES.to_owned(), answer)]))
}

/// The verdicts the run gave itself among `claims` -- the image it was
/// handed, which the machine started from, and what crossed the wires --
/// said as answer lines of its own (`TESTD run ...`, roadmap M0.268) into
/// the run's console in `run` ([`report::RUN_CONSOLE`]), which is kept as
/// the machines' consoles are, each with what it held by: what crossed the
/// wires by the record of its verdicts (`traffic.txt`), by its length and
/// digest; the image by its having started, `display`.
fn told(
    claims: &mut [report::Claim],
    carried: &Carried,
    run: &Path,
    display: &str,
) -> Result<(), Error> {
    let traffic = std::fs::read(run.join("traffic.txt")).ok();
    let lines = report::told_by_the_run(
        claims,
        &carried.claims,
        |claim| match &traffic {
            Some(record) if claim.id == WIRES => report::said_content(record),
            _ => report::said_value(&format!("{display} started from the image it was handed")),
        },
        report::now(),
    );
    if lines.is_empty() {
        return Ok(());
    }
    let console = run.join(report::RUN_CONSOLE);
    std::fs::write(&console, &lines).with_context(|| format!("writing {}", console.display()))?;
    let records: String = atomos_test_answer::transcript::lines(&lines)
        .zip(1..)
        .map(|(line, number)| atomos_test_answer::transcript::record(number, line))
        .collect();
    let transcript = run.join(report::RUN_TRANSCRIPT);
    std::fs::write(&transcript, records)
        .with_context(|| format!("writing {}", transcript.display()))
}

/// The hardware address the machine itself sends from on `wire`: the
/// image's card -- or, where the wire is a WLAN's, the radio the machine
/// joins it by, whose frames the access point the test stands for inside
/// the machine bridges onto the wire. The card there is the access point's
/// own, and what it and its bridge say is the test's, not the machine's.
fn machine_on<'a>(wire: &'a plan::Wire, radios: &'a [plan::Aerial]) -> &'a str {
    radios
        .iter()
        .find(|aerial| aerial.wire == wire.card)
        .map_or(wire.card.as_str(), |aerial| aerial.port.as_str())
}

/// The claims the run leaves out, as [`left_out`] answers.
type Chosen = (BTreeMap<String, String>, String);

/// What `asked` leaves out of what `carried` claims, as [`left_out`]
/// answers, and what it leaves unbroken (measurement 0073), each by its id
/// with the `--unbroken` that said it -- which the run's own breaking reads,
/// and no machine.
fn chosen(
    asked: &Asked<'_>,
    carried: &Carried,
    display: &str,
) -> Result<(Chosen, BTreeMap<String, String>), Error> {
    let unbroken = leaving::unbroken_claims(asked.unbroken, &carried.claims)
        .map_err(|why| anyhow!("{display}: {why}"))?;
    Ok((left_out(asked.left_out, carried, display)?, unbroken))
}

/// The claims `left_out` leaves out of what `carried` claims (Q-187), each
/// by its id with why -- which the report says -- and their ids, a line each, as both
/// machines are handed them, which do not ask them.
fn left_out(
    left_out: &[LeftOut],
    carried: &Carried,
    display: &str,
) -> Result<(BTreeMap<String, String>, String), Error> {
    let mut left = leaving::left_claims(left_out, &carried.claims)
        .map_err(|why| anyhow!("{display}: {why}"))?;
    super::steps::whole(&mut left, &carried.claims, display)?;
    let ids = lines_of(left.keys());
    Ok((left, ids))
}

/// Ids, a line each, as a machine is handed them.
pub(super) fn lines_of<'a>(ids: impl Iterator<Item = &'a String>) -> String {
    ids.fold(String::new(), |mut lines, id| {
        lines.push_str(id);
        lines.push('\n');
        lines
    })
}

/// The breaking run (Q-239): the image booted once more, each claim that held
/// broken, asked, mended and asked again -- each line heard by the test's
/// `recorder` as it is said, and every claim's entry taken into the record,
/// each test of steps' as its last check came out in the test's own world,
/// `stepped` -- with a failure where one did not hold before anything was
/// broken, held while broken or did not hold again ([`verdict`]).
fn broke(
    output: &Output,
    (boot, recorder): (&Boot<'_>, &Recorder<'_>),
    run: &Path,
    (first, stepped): (&str, &super::steps::Stepped),
) -> Result<(), Error> {
    let display = boot.display;
    let at = run.join("broken");
    std::fs::create_dir_all(&at).with_context(|| format!("creating {}", at.display()))?;
    let said = boot.booted(&at, (true, None), |image, prober, _, _| {
        broken_by(
            output,
            (display, first, boot.keys.left_out.unwrap_or_default()),
            (boot.carried, boot.unbroken),
            &at,
            (image, prober),
            recorder.listening(Phase::Breaking),
        )
    })?;
    let mut broken = report::every_broken(&said);
    broken.extend(stepped.broken.iter().cloned());
    recorder.broken(&broken, boot.unbroken, &boot.carried.claims)?;
    output.summary(&broken_summary(display, &broken));
    verdict(display, &broken, run)
}

/// What was done to the machine, said; and a failure where it did not come
/// back whole from all of it.
fn came_back(
    output: &Output,
    display: &str,
    disturbed: &[Disturbed],
    run: &Path,
) -> Result<(), Error> {
    if disturbed.is_empty() {
        return Ok(());
    }
    output.summary(&disturbing::summary(display, disturbed));
    let lost = disturbed.iter().filter(|done| !done.recovered()).count();
    if lost > 0 {
        bail!(
            "{display} did not hold through, or come back whole from, {lost} of what was done \
             to it; what both machines said is kept in {}",
            run.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use atomos_config::coverage::record::Connection;
    use atomos_config::schema::vault::Unlock;
    use atomos_output::Output;
    use atomos_packet::capture;
    use atomos_port::Port;

    use super::super::connections::Windows;
    use super::super::connections::tests::{begun, handshake};
    use super::super::record::{Recorder, Recording, Subject};
    use super::super::tests::{asked_plainly, wire, wired};
    use crate::command_line::arguments::{Report, ReportFormat};

    /// The six octets of a hardware address as the plan writes it.
    fn octets(card: &str) -> Vec<u8> {
        card.split(':')
            .map(|pair| u8::from_str_radix(pair, 16).expect("a hexadecimal pair"))
            .collect()
    }

    /// `frames` in a capture of pcap's format, as the leaf writes one:
    /// Ethernet, each frame whole.
    fn capture_of(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut written = capture::header(capture::ETHERNET, 65_535).to_vec();
        for frame in frames {
            let length = u32::try_from(frame.len()).expect("small");
            written.extend(capture::record((0, 0), frame, length).expect("a record holds it"));
        }
        written
    }

    /// An ARP announcement from `card` of 192.168.10.5 (RFC 5227).
    fn announced(card: &str) -> Vec<u8> {
        let mut frame = vec![0xff; 6];
        frame.extend(octets(card));
        frame.extend([0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1]);
        frame.extend(octets(card));
        frame.extend([192, 168, 10, 5]);
        frame.extend([0; 6]);
        frame.extend([192, 168, 10, 5]);
        frame
    }

    /// A router solicitation from `card` (RFC 4861, section 4.1), as a
    /// kernel with IPv6 on sends one: from the unspecified address to the
    /// all-routers group, `ICMPv6` behind IPv6's header (RFC 8200, section 3).
    fn solicited(card: &str) -> Vec<u8> {
        let mut frame = vec![0x33, 0x33, 0, 0, 0, 2];
        frame.extend(octets(card));
        frame.extend([0x86, 0xdd, 0x60, 0, 0, 0, 0, 8, 58, 255]);
        frame.extend([0; 16]);
        frame.extend([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02]);
        frame.extend([133, 0, 0, 0, 0, 0, 0, 0]);
        frame
    }

    /// Verifies: REQ-VAULT-238. Technique: partition -- with the vault's
    /// copy and without, with claims left out and unbroken and without.
    /// Oracle: specification. A boot hands on the vault's copy made for the
    /// run, never another, and the claims' ids only where there are any.
    #[test]
    fn a_boot_hands_on_what_was_made_for_it_as_made() {
        use atomos_config::schema::vault::Unlock;
        use atomos_secret::SecretBox;
        let directory = super::super::tests::a_project_s_directory(&[]);
        let at = directory.path();
        let path = at.join("image.efi");
        let carried = wired("", "", Vec::new());
        let asking = crate::vault::Asking::new(true);
        let proofs = atomos_modulekit::proofs::Kept::new();
        let asked = asked_plainly(&asking, &proofs);
        let enrolled =
            crate::testing::enrolling::tests::enrolled_on_a_thread(&at.join("keys"), "files");
        let stood = super::super::handing::Stood {
            provided: None,
            fed: None,
        };
        let passphrase: SecretBox<str> = SecretBox::from(String::from("a test's own"));
        let vault =
            atomos_vault::Vault::create(&passphrase, atomos_cryptography::password::Cost::FLOOR)
                .expect("a vault");
        let shadow = super::super::Shadow {
            copy: super::super::VaultCopy::new(String::new(), passphrase),
            way: Unlock::Tpm,
            vault,
        };
        let unbroken = BTreeMap::new();
        let made = |shadow, capture| super::Made {
            root: at,
            testd: super::super::fixtures::Daemon::of(&[], &[]),
            shadow,
            setup: None,
            prober: None,
            keys: (Some("authority"), None, None),
            stood: &stood,
            enrolled: &enrolled,
            capture,
        };
        let kept = super::boot(
            (&path, "files.efi", &carried),
            &asked,
            &made(Some(&shadow), true),
            ("wire:a\n", &unbroken),
        );
        assert!(
            kept.shadow
                .is_some_and(|handed| std::ptr::eq(handed, &raw const shadow))
        );
        assert_eq!(kept.keys.authority, Some("authority"));
        assert!(kept.keys.stood.is_some());
        assert_eq!(kept.keys.left_out, Some("wire:a\n"));
        assert!(kept.capture);
        let plain = super::boot(
            (&path, "files.efi", &carried),
            &asked,
            &made(None, false),
            ("", &unbroken),
        );
        assert!(plain.shadow.is_none());
        assert_eq!(plain.keys.left_out, None);
        assert_eq!(plain.display, "files.efi");
    }

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (the manual's disturbances: the run fails, naming where both machines' lines are kept).
    #[test]
    fn a_machine_that_did_not_come_back_whole_from_what_was_done_to_it_fails_the_run() {
        // Partition: nothing done, all of it come back from, and some of it
        // not. Oracle: the disturbances -- a machine that does not come back
        // whole fails, saying how many and where both machines' words are
        // kept.
        use super::super::disturbing::Disturbance;
        use super::super::disturbing::tests::disturbed;
        let output = Output::new(false);
        let run = Path::new("/run/gw");
        super::came_back(&output, "gw.efi", &[], run).expect("nothing done");
        let whole = [disturbed(Disturbance::Reset, &[])];
        super::came_back(&output, "gw.efi", &whole, run).expect("come back whole");
        let lost = [
            disturbed(Disturbance::Reset, &[]),
            disturbed(Disturbance::Reboot, &[("a:one", "a.one:1")]),
        ];
        let refused = super::came_back(&output, "gw.efi", &lost, run).expect_err("not whole");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "gw.efi did not hold through, or come back whole from, 1 of what was done to it; \
             what both machines said is kept in /run/gw"
        );
    }

    #[test]
    fn a_prober_that_doubts_itself_is_warned_of_with_where_it_said_so() {
        // Oracle: docs/warnings, prober-doubts-itself -- the warning names
        // the prober's serial log in the run's directory.
        let warning = super::doubting(std::path::Path::new("/run/gw"));
        assert_eq!(
            warning.entry,
            &atomos_config::warnings::PROBER_DOUBTS_ITSELF
        );
        assert_eq!(
            warning.text,
            "the prober's claims about itself did not all hold, so what it answered may be wrong \
             too: what it said is in /run/gw/prober.serial.log"
        );
    }

    /// Verifies: REQ-TPM-19, REQ-TPM-22. Technique: partition. Oracle:
    /// specification. The stand-in for atomos Setup is read from the
    /// directory of atomos's programs only where a vault the test boots
    /// opens at boot -- by its TPM, a passphrase or its hypervisor -- or a
    /// machine it boots takes updates -- the machine's own or a
    /// neighbour's -- and is said missing, by its place, where it is not
    /// there.
    #[test]
    fn the_stand_in_is_read_only_where_a_vault_opens_at_boot_or_a_machine_takes_updates() {
        let at = tempfile::Builder::new()
            .prefix("atomos-test-stand-in-")
            .tempdir()
            .expect("a directory of the test's own");
        let named = at.path().join(atomos_programs::TEST_SETUP.name);
        let elsewhere = Path::new("/nonexistent");
        let plain = wired(
            "",
            "base:hostname\t4\thostname:1\tfile-equals\t/etc/hostname\tgw\n",
            Vec::new(),
        );
        let updated = wired(
            "",
            "base:hostname\t4\thostname:1\tfile-equals\t/etc/hostname\tgw\nupdates:floor\t3\tupdate.floor:1\tcommand-succeeds\ttrue\n",
            Vec::new(),
        );
        // No vault opens at boot, and nothing takes updates: nothing read,
        // not even where nothing is.
        let asking = crate::vault::Asking::new(true);
        let proofs = atomos_modulekit::proofs::Kept::new();
        let asked = super::super::Asked {
            building: crate::program::Where {
                programs: crate::shipped::Directory::named(elsewhere),
                ..crate::program::Where::default()
            },
            ..asked_plainly(&asking, &proofs)
        };
        assert!(
            super::stand_in(&asked, (None, &plain))
                .expect("nothing asked")
                .is_none()
        );
        // The machine's own vault opens at boot, on each way, or it takes
        // updates: the program in the directory, held to be one the machine
        // runs -- this test's own.
        let program = std::fs::read(std::env::current_exe().expect("this test")).expect("read");
        std::fs::write(&named, &program).expect("written");
        let asked = super::super::Asked {
            building: crate::program::Where {
                programs: crate::shipped::Directory::named(at.path()),
                ..crate::program::Where::default()
            },
            ..asked_plainly(&asking, &proofs)
        };
        for way in [Unlock::Tpm, Unlock::Passphrase, Unlock::Hypervisor] {
            assert_eq!(
                super::stand_in(&asked, (Some(way), &plain)).expect("where it is"),
                Some(program.clone()),
                "{way:?}"
            );
        }
        assert_eq!(
            super::stand_in(&asked, (None, &updated)).expect("where it is"),
            Some(program.clone())
        );
        assert!(atomos_test_image::fitting::takes_updates(&updated.claims));
        assert!(!atomos_test_image::fitting::takes_updates(&plain.claims));
        // A neighbour that takes updates, the machine itself none and no
        // vault of its opening at boot: read for the neighbour.
        let project = super::super::tests::a_project_s_directory(&["keeper"]);
        let mut neighbour = super::super::tests::a_machine_beside(
            &project.path().join("keeper"),
            &project.path().join("keys"),
            "keeper",
        );
        neighbour.carried.claims = updated.claims.clone();
        let neighbours = [neighbour];
        let beside = super::super::Asked {
            neighbours: &neighbours,
            ..asked
        };
        assert_eq!(
            super::stand_in(&beside, (None, &plain)).expect("where it is"),
            Some(program)
        );
        // Needed, and none in the directory: said.
        std::fs::remove_file(&named).expect("removed");
        let programs = crate::shipped::Directory::named(at.path());
        let missing = super::sealing(programs, true).expect_err("missing");
        let said = atomos_error::said(missing.as_ref());
        assert!(
            said.starts_with(&format!(
                "{} is not in {}",
                atomos_programs::TEST_SETUP.name,
                at.path().display()
            )),
            "{said}"
        );
        assert!(
            super::sealing(programs, false)
                .expect("nothing asked")
                .is_none()
        );
    }

    /// Verifies: REQ-TPM-19. Technique: partition -- with the vault's copy
    /// and Setup's stand-in and without, with claims left out and without. Oracle: specification. A boot hands on what was made for
    /// it as made, and the claims' ids only where there are any.
    #[test]
    fn a_boot_hands_on_the_vault_s_copy_and_setup_s_stand_in_as_made() {
        use atomos_secret::SecretBox;
        let directory = super::super::tests::a_project_s_directory(&[]);
        let at = directory.path();
        let path = at.join("image.efi");
        let carried = wired("", "", Vec::new());
        let asking = crate::vault::Asking::new(true);
        let proofs = atomos_modulekit::proofs::Kept::new();
        let asked = asked_plainly(&asking, &proofs);
        let enrolled =
            crate::testing::enrolling::tests::enrolled_on_a_thread(&at.join("keys"), "files");
        let stood = super::super::handing::Stood {
            provided: None,
            fed: None,
        };
        let passphrase: SecretBox<str> = SecretBox::from(String::from("a test's own"));
        let vault =
            atomos_vault::Vault::create(&passphrase, atomos_cryptography::password::Cost::FLOOR)
                .expect("a vault");
        let shadow = super::super::Shadow {
            copy: super::super::VaultCopy::new(String::new(), passphrase),
            way: Unlock::Tpm,
            vault,
        };
        let unbroken = BTreeMap::new();
        let made = |(shadow, setup), capture| super::Made {
            root: at,
            testd: super::super::fixtures::Daemon::of(&[], &[]),
            shadow,
            setup,
            prober: None,
            keys: (Some("authority"), None, None),
            stood: &stood,
            enrolled: &enrolled,
            capture,
        };
        let setup: &[u8] = b"\x7fELF setup";
        let sealed = super::boot(
            (&path, "files.efi", &carried),
            &asked,
            &made((Some(&shadow), Some(setup)), true),
            ("wire:a\n", &unbroken),
        );
        assert!(
            sealed
                .shadow
                .is_some_and(|handed| std::ptr::eq(handed, &raw const shadow))
        );
        assert_eq!(sealed.setup, Some(setup));
        assert_eq!(sealed.keys.authority, Some("authority"));
        assert!(sealed.keys.stood.is_some());
        assert_eq!(sealed.keys.left_out, Some("wire:a\n"));
        assert!(sealed.capture);
        let plain = super::boot(
            (&path, "files.efi", &carried),
            &asked,
            &made((None, None), false),
            ("", &unbroken),
        );
        assert!(plain.shadow.is_none() && plain.setup.is_none());
        assert_eq!(plain.keys.left_out, None);
        assert_eq!(plain.display, "files.efi");
    }

    /// Nothing left out and nothing left unbroken where the test is asked
    /// plainly: no claim, and no line handed to either machine.
    #[test]
    fn a_test_asked_plainly_leaves_out_nothing_and_breaks_every_claim() {
        let asking = crate::vault::Asking::new(true);
        let proofs = atomos_modulekit::proofs::Kept::new();
        let carried = wired(
            "",
            "base:hostname\t4\thostname:1\tfile-equals\t/etc/hostname\tgw\n",
            Vec::new(),
        );
        let ((left, left_ids), unbroken) =
            super::chosen(&asked_plainly(&asking, &proofs), &carried, "gw.efi").expect("chosen");
        assert!(left.is_empty() && unbroken.is_empty());
        assert_eq!(left_ids, "");
    }

    #[test]
    fn an_image_made_for_a_test_already_is_never_broken_and_one_that_ships_is_as_asked() {
        // Q-239: the breaking run as asked -- but for an image a test was
        // made from already, which cannot be made into one that breaks.
        let asking = crate::vault::Asking::new(true);
        let proofs = atomos_modulekit::proofs::Kept::new();
        let output = atomos_output::Output::new(false);
        let shipped = wired("", "", Vec::new());
        let fitted = super::super::Carried {
            fitted: true,
            ..wired("", "", Vec::new())
        };
        let asked = asked_plainly(&asking, &proofs);
        assert!(super::breaks(&asked, &shipped, "gw.efi", &output));
        assert!(!super::breaks(&asked, &fitted, "gw.efi", &output));
        let unbroken = super::super::Asked {
            breaking: false,
            ..asked_plainly(&asking, &proofs)
        };
        assert!(!super::breaks(&unbroken, &shipped, "gw.efi", &output));
    }

    #[test]
    fn what_crossed_the_wires_is_answered_from_each_card_s_frames() {
        // Technique: partition -- not captured, a capture with nothing in
        // the clear, one that is no capture, one not kept. Oracle: the pcap
        // file format (its global header) and round 14's scan.
        let run = tempfile::Builder::new()
            .prefix("atomos-running-")
            .tempdir()
            .expect("a directory of the test's own");
        // The image's claim of its wires, as the build writes it: it answers
        // on no port, asks for names over TLS and provides no link.
        let claimed = format!(
            "{}\t4\ttraffic:-\twires-encrypted\t-;over-tls;-\n",
            super::WIRES
        );
        let carried = wired("", &claimed, vec![wire("52:54:00:00:00:02", "lan")]);
        let answered = |captured| super::answered_here(&carried, run.path(), captured);
        assert!(answered(false).expect("nothing captured").is_empty());
        let card = run.path().join("card0.pcap");
        assert!(
            format!("{:#}", answered(true).expect_err("not kept"))
                .starts_with(&format!("reading {}", card.display()))
        );
        let silent = format!(
            "the card {} said nothing on its wire: none of the machine's frames there was \
             judged",
            carried.wires[0].card
        );
        std::fs::write(&card, capture_of(&[])).expect("written");
        assert_eq!(
            answered(true).expect("read"),
            BTreeMap::from([(super::WIRES.to_owned(), super::Answer::Failed(silent))])
        );
        // An ARP announcement of the card's: nothing in the clear but by its
        // row.
        std::fs::write(&card, capture_of(&[announced(&carried.wires[0].card)])).expect("written");
        assert_eq!(
            answered(true).expect("read"),
            BTreeMap::from([(super::WIRES.to_owned(), super::Answer::Held)])
        );
        std::fs::write(&card, [0; 24]).expect("written");
        assert_eq!(
            format!("{:#}", answered(true).expect_err("no capture")),
            format!(
                "the capture of the card {}: not a pcap capture",
                carried.wires[0].card
            )
        );
    }

    #[test]
    fn what_the_run_answered_itself_is_kept_in_its_own_console_with_what_it_held_by() {
        // Technique: example of a run that answered both claims of its own
        // -- the image's, what crossed the wires -- and one a daemon did.
        // Oracle: roadmap M0.268: the run's console holds a line of the
        // run's each (`TESTD run`), what crossed the wires held by the
        // record of its verdicts, by its digest alone; no console where the
        // run answered nothing.
        use atomos_test_answer::{Answer as Line, Speaker};

        use crate::testing::report::{self, Answer, Claim};
        let run = tempfile::Builder::new()
            .prefix("atomos-running-")
            .tempdir()
            .expect("a directory of the test's own");
        let claimed = format!(
            "output:built/uki\t4\ttarget:2\tartefact\tuki\n\
             {}\t4\ttraffic:-\twires-encrypted\t-;over-tls;-\n",
            super::WIRES
        );
        let carried = wired("", &claimed, Vec::new());
        let console = run.path().join(report::RUN_CONSOLE);
        let mut daemons = vec![Claim::new("a:b", "a:1", Answer::Unasked("left".to_owned()))];
        super::told(&mut daemons, &carried, run.path(), "gw").expect("nothing to tell");
        assert!(!console.exists());
        std::fs::write(run.path().join("traffic.txt"), "lan: dns over tls\n").expect("written");
        let mut claims = vec![
            Claim::new("output:built/uki", "target:2", Answer::Held),
            Claim::new(super::WIRES, "traffic:-", Answer::Held),
        ];
        super::told(&mut claims, &carried, run.path(), "gw").expect("told");
        let told: Vec<Line> = std::fs::read_to_string(&console)
            .expect("kept")
            .lines()
            .filter_map(Line::read)
            .collect();
        assert_eq!(told.len(), 2, "{told:?}");
        assert!(told.iter().all(|line| line.speaker == Speaker::Run));
        // The same lines in the run's transcript, which a record reads.
        let transcript = std::fs::read(run.path().join(report::RUN_TRANSCRIPT)).expect("kept");
        assert_eq!(
            atomos_test_answer::transcript::read(&transcript)
                .and_then(atomos_test_answer::transcript::Transcript::ended)
                .expect("whole"),
            std::fs::read_to_string(&console).expect("kept")
        );
        assert_eq!(
            told[0].raw,
            Some(report::said_value(
                "gw started from the image it was handed"
            ))
        );
        assert_eq!(told[0].asked, Some(report::said_value("uki")));
        assert_eq!(
            told[1].raw,
            Some(report::said_content(b"lan: dns over tls\n"))
        );
        assert_eq!(told[1].asked, Some(report::said_value("-;over-tls;-")));
        assert!(told.iter().all(|line| line.at.is_some()));
        assert_eq!(claims[1].said.as_deref(), Some(&told[1]));
    }

    #[test]
    fn a_wlan_s_frames_are_the_machine_s_by_its_radio_and_the_access_point_s_are_the_test_s() {
        // Technique: partition of the senders on a WLAN's wire -- the
        // access point's card the test gives the machine, and the radio the
        // machine joins the WLAN by -- and of wires with and without an
        // access point. Oracle: the plan (`plan::radios`), which bridges the
        // radio's frames onto the access point's card, and the
        // classification's table, which names no IPv6 frame but multicast
        // DNS's.
        use atomos_config::expectations::wire::Radio;
        let run = tempfile::Builder::new()
            .prefix("atomos-running-")
            .tempdir()
            .expect("a directory of the test's own");
        let claimed = format!(
            "{}\t4\ttraffic:-\twires-encrypted\t-;of-the-network;-\n",
            super::WIRES
        );
        let mut carried = wired("", &claimed, vec![wire("52:54:00:00:00:02", "shop")]);
        let card = carried.wires[0].card.clone();
        assert_eq!(super::machine_on(&carried.wires[0], &carried.radios), card);
        carried.radios = vec![super::super::plan::Aerial {
            radio: Radio {
                network: "shop".to_owned(),
                ssid: "Shop Floor".to_owned(),
                entry: "shop-passphrase".to_owned(),
                place: "networks.wifi.passphrase:6:19".parse().expect("an origin"),
            },
            port: "3c:22:fb:5a:10:01".to_owned(),
            wire: card.clone(),
        }];
        assert_eq!(
            super::machine_on(&carried.wires[0], &carried.radios),
            "3c:22:fb:5a:10:01"
        );
        let radio = "3c:22:fb:5a:10:01";
        let captured = |frames: &[Vec<u8>]| {
            std::fs::write(run.path().join("card0.pcap"), capture_of(frames)).expect("written");
            super::answered_here(&carried, run.path(), true).expect("read")
        };
        // The access point's own, and its bridge's, are the test's: beside
        // the machine's announcement by its radio, nothing is found.
        assert_eq!(
            captured(&[announced(radio), solicited(&card)]),
            BTreeMap::from([(super::WIRES.to_owned(), super::Answer::Held)])
        );
        // The machine's, by its radio: judged.
        assert_eq!(
            captured(&[announced(radio), solicited(radio)]),
            BTreeMap::from([(
                super::WIRES.to_owned(),
                super::Answer::Failed(
                    "IPv6 next header 58 to ff02::2, which no row names".to_owned()
                )
            )])
        );
        // The access point alone: its card is no machine's, and the machine
        // said nothing that was judged.
        assert_eq!(
            captured(&[announced(&card)]),
            BTreeMap::from([(
                super::WIRES.to_owned(),
                super::Answer::Failed(format!(
                    "the card {radio} said nothing on its wire: none of the machine's frames \
                     there was judged"
                ))
            )])
        );
    }

    #[test]
    fn the_frames_are_kept_where_the_image_claims_what_crosses_its_wires() {
        // Technique: partition -- the claim made or not, left out or not,
        // wires or none. Oracle: round 14's security scan, which reads the
        // frames of the first boot alone where the claim is asked.
        let claimed = format!(
            "{}\t4\ttraffic:-\twires-encrypted\t-;over-tls;-\n",
            super::WIRES
        );
        let wires = || vec![wire("52:54:00:00:00:02", "lan")];
        let nothing_left = BTreeMap::new();
        assert!(super::capturing(
            &wired("", &claimed, wires()),
            &nothing_left
        ));
        let left = BTreeMap::from([(super::WIRES.to_owned(), "left out".to_owned())]);
        assert!(!super::capturing(&wired("", &claimed, wires()), &left));
        assert!(!super::capturing(
            &wired("", &claimed, Vec::new()),
            &nothing_left
        ));
        assert!(!super::capturing(
            &wired(
                "",
                "base:hostname\t4\thostname:1\tcommand-contains\tgw\thostname\n",
                wires()
            ),
            &nothing_left
        ));
    }

    /// A machine that names itself `gw`, as its image claims.
    const NAMED: &str = "base:microcode/revision\t2\tbase\tfile-contains\t/proc/cpuinfo\tmicrocode\n\
        system:hostname/file\t1\tname:3\tfile-equals\t/etc/hostname\tgw\n";

    /// A recording that asks for the coverage record at `file` alone, and a
    /// subject of its run in `run`.
    fn surveying(file: &std::path::Path, run: &std::path::Path) -> (Recording, Subject) {
        let recording = Recording::new(
            &[Report {
                format: ReportFormat::Coverage,
                file: file.to_owned(),
            }],
            std::time::SystemTime::now(),
        )
        .expect("begun");
        let subject = Subject::new("gw", (std::path::Path::new("gw.efi"), None, None), run);
        (recording, subject)
    }

    #[test]
    fn a_coverage_record_gains_the_ports_a_run_saw_connected_while_a_test_was_asked() {
        // A state transition of the run's record: an earlier machine's
        // connections, then this one's taken in beside them -- the port the
        // prober's handshake reached while `tests:releases` was asked, read
        // from the run's capture of its one card. Oracle: pcap's and TCP's
        // formats (the capture built of them) and the record's documented
        // form (atomos_config::coverage::record).
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("coverage.json");
        let capture = directory.path().join("card0.pcap");
        std::fs::write(&capture, begun()).expect("written");
        let mut windows = Windows::of(directory.path(), 1, true);
        windows
            .around("tests:releases", || {
                std::fs::write(&capture, [begun(), handshake(80, None)].concat())?;
                Ok(())
            })
            .expect("asked");
        // The machine's card and the prober's, as the capture has them.
        let carried = wired(
            "",
            NAMED,
            vec![super::super::plan::Wire {
                card: "52:54:00:a0:00:00".to_owned(),
                ..wire("52:54:00:a1:00:00", "home")
            }],
        );
        let (recording, subject) = surveying(&file, directory.path());
        let recorder = Recorder::new(
            Some(&recording),
            subject,
            &crate::testing::tests::claims_of(NAMED),
        );
        let earlier = Connection {
            machine: "nas".to_owned(),
            test: "tests:shares".to_owned(),
            network: "home".to_owned(),
            port: Port::tcp(445),
        };
        recorder.connected(vec![earlier]).expect("written");
        let output = Output::new(false);
        super::seen(("gw.atomos.yaml", &carried), &windows, &recorder, &output).expect("seen");
        assert_eq!(
            std::fs::read_to_string(&file).expect("read"),
            "{\n  \"connections\": [\n    {\n      \"machine\": \"gw\",\n      \
             \"test\": \"tests:releases\",\n      \"network\": \"home\",\n      \
             \"port\": \"tcp/80\"\n    },\n    {\n      \"machine\": \"nas\",\n      \
             \"test\": \"tests:shares\",\n      \"network\": \"home\",\n      \
             \"port\": \"tcp/445\"\n    }\n  ],\n  \"services\": []\n}\n"
        );
    }

    #[test]
    fn a_run_s_surface_is_read_only_where_a_record_asks_and_it_can_be_seen() {
        // Technique: equivalence partitioning over the run -- no coverage
        // record asked, one that kept no capture, a class's device that
        // names itself at boot, and a capture that cannot be read. Oracle:
        // the record's documented empty form, unchanged, and the file the
        // error names.
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("coverage.json");
        let output = Output::new(false);
        let missing = Windows::of(directory.path(), 1, true);
        let carried = |claims: &str| {
            wired(
                "",
                claims,
                vec![super::super::plan::Wire {
                    card: "52:54:00:a0:00:00".to_owned(),
                    ..wire("52:54:00:a1:00:00", "home")
                }],
            )
        };
        let named = carried(NAMED);
        // Asked for nothing: the capture, not there, is never read.
        let unasked = Recorder::new(
            None,
            surveying(&file, directory.path()).1,
            &crate::testing::tests::claims_of(NAMED),
        );
        super::seen(("gw.atomos.yaml", &named), &missing, &unasked, &output).expect("not asked");
        let (recording, subject) = surveying(&file, directory.path());
        let recorder = Recorder::new(
            Some(&recording),
            subject,
            &crate::testing::tests::claims_of(NAMED),
        );
        super::seen(
            ("gw.atomos.yaml", &named),
            &Windows::default(),
            &recorder,
            &output,
        )
        .expect("nothing kept");
        super::seen(
            ("gw.atomos.yaml", &carried("")),
            &missing,
            &recorder,
            &output,
        )
        .expect("a class's device");
        recording.finished().expect("written");
        assert_eq!(
            std::fs::read_to_string(&file).expect("read"),
            "{\n  \"connections\": [],\n  \"services\": []\n}\n"
        );
        // A capture the run kept that is not there is said by its file.
        let mut asked = Windows::of(directory.path(), 1, true);
        asked.around("tests:releases", || Ok(())).expect("asked");
        let unread = super::seen(("gw.atomos.yaml", &named), &asked, &recorder, &output)
            .expect_err("no capture");
        assert!(
            atomos_error::said(unread.as_ref()).starts_with(&format!(
                "reading {}: ",
                directory.path().join("card0.pcap").display()
            )),
            "{}",
            atomos_error::said(unread.as_ref())
        );
    }

    #[test]
    fn an_end_of_a_link_is_tested_only_with_its_project() {
        // The other end of the link answers what it carries: tested alone,
        // it is refused, naming the link; beside its project, it is not.
        let end = wired(
            "",
            "links:carries/berlin-hamburg\t4\tlinks.name:3\troutes\tlan\tberlin-hamburg\n",
            vec![wire("52:54:00:00:00:02", "lan")],
        );
        let real = super::qemu::Clock::Real;
        let said = format!(
            "{:#}",
            super::can_be_tested("gw.atomos.yaml", &end, (&[], real)).expect_err("alone")
        );
        assert_eq!(
            said,
            "gw.atomos.yaml is an end of the link \"berlin-hamburg\", whose other end only its \
             project's test boots beside it: test the machine as a machine of its project"
        );
        let project = super::super::tests::a_project_s_directory(&["hamburg"]);
        let other_end = [super::super::tests::a_machine_beside(
            &project.path().join("hamburg"),
            &project.path().join("keys"),
            "hamburg",
        )];
        assert!(super::can_be_tested("gw.atomos.yaml", &end, (&other_end, real)).is_ok());
        let alone = wired(
            "",
            "base:hostname\t4\thostname:1\tfile-equals\t/etc/hostname\tgw\n",
            Vec::new(),
        );
        assert!(super::can_be_tested("gw.atomos.yaml", &alone, (&[], real)).is_ok());
        // Beside its other end on the virtual clock: refused as the machines'
        // one time is ([`super::one_time`]), naming the neighbour.
        let raced = super::can_be_tested(
            "gw.atomos.yaml",
            &end,
            (&other_end, super::qemu::Clock::Virtual),
        )
        .expect_err("raced beside its neighbour");
        let said = atomos_error::said(raced.as_ref());
        assert!(
            said.contains("and hamburg beside it on clocks of theirs"),
            "{said}"
        );
    }

    /// Verifies: the coordinator's ruling of 2026-12-31 on the eight-hour
    /// router (open-reds dc3e7067f8): the virtual clock is a machine's
    /// alone. Technique: example -- a machine with and without neighbours,
    /// on either clock. Oracle: the refusal's sentence, naming the machine
    /// and each neighbour and saying what to do instead; none on the real
    /// clock, none for a machine alone.
    #[test]
    fn a_machine_races_on_the_virtual_clock_only_alone() {
        let said = format!(
            "{:#}",
            super::one_time(
                "router.atomos.yaml",
                &["desk", "printer"],
                super::qemu::Clock::Virtual
            )
            .expect_err("neighbours on the virtual clock")
        );
        assert_eq!(
            said,
            "ATOMOS_TEST_CLOCK=virtual would race router.atomos.yaml on a clock of its own and \
             desk, printer beside it on clocks of theirs: machines that talk to each other share \
             one time, which machines racing on clocks of their own never keep -- a neighbour's \
             waits for an answer pass in a moment, and what one issues for an hour has ended for \
             the other before it began. Test it on the real clock, which every machine of a test \
             shares (ATOMOS_TEST_CLOCK=real, or none), or on the virtual clock a machine with no \
             neighbour"
        );
        assert!(super::one_time("router.atomos.yaml", &[], super::qemu::Clock::Virtual).is_ok());
        assert!(super::one_time("router.atomos.yaml", &["desk"], super::qemu::Clock::Real).is_ok());
    }

    /// Verifies: Q-274 (an end of a link between sites is tested only beside
    /// its project's other end) through the whole of a test of an image, as
    /// `atomos test` asks it. Technique: example -- an end of a link tested
    /// alone. Oracle: the refusal's sentence, said before anything of the
    /// run is made or booted, and the run's directory kept as a failed
    /// run's is ([`super::super::building::finished`]).
    #[test]
    fn a_test_of_an_end_of_a_link_alone_fails_before_anything_of_its_run_is_made() {
        let asking = crate::vault::Asking::new(true);
        let proofs = atomos_modulekit::proofs::Kept::new();
        let asked = asked_plainly(&asking, &proofs);
        let output = Output::new(false);
        let run = tempfile::tempdir().expect("a directory of the test's own");
        let end = wired(
            "",
            "links:carries/berlin-hamburg\t4\tlinks.name:3\troutes\tlan\tberlin-hamburg\n",
            vec![wire("52:54:00:00:00:02", "lan")],
        );
        let path = run.path().join("gw.efi");
        let refused = super::tested((&path, "gw.atomos.yaml"), &end, run.path(), &asked, &output)
            .expect_err("tested alone");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "gw.atomos.yaml is an end of the link \"berlin-hamburg\", whose other end only its \
             project's test boots beside it: test the machine as a machine of its project"
        );
        assert!(run.path().is_dir(), "a failed run's directory is kept");
        assert_eq!(
            std::fs::read_dir(run.path()).expect("read").count(),
            0,
            "nothing of the run made"
        );
    }

    /// Verifies: REQ-BUILD-785. Technique: error guessing (the signer of a
    /// run on a thread of the run's process, as `atomos test` asked it
    /// before the coordinator's ruling 2 (a) on the enginesigning review).
    /// Oracle: specification. A test of an image enrols its machine under
    /// the signer it starts beside the run, `atomos __sign --test-run`:
    /// from a unit test, whose program is no signer, the run's key is left
    /// unasked and the run ends there -- one on a thread would have
    /// answered it.
    #[test]
    fn a_test_of_an_image_asks_the_run_s_keys_of_a_signer_beside_the_run() {
        let asking = crate::vault::Asking::new(true);
        let proofs = atomos_modulekit::proofs::Kept::new();
        let keys = tempfile::tempdir().expect("a keys directory");
        crate::testing::enrolling::tests::a_db_key(keys.path());
        let asked = super::super::Asked {
            project_keys: Some(keys.path()),
            ..asked_plainly(&asking, &proofs)
        };
        let output = Output::new(false);
        let run = tempfile::tempdir().expect("a directory of the test's own");
        let plain = wired(
            "",
            "base:hostname\t4\thostname:1\tfile-equals\t/etc/hostname\tgw\n",
            Vec::new(),
        );
        let path = run.path().join("gw.efi");
        let refused = super::tested(
            (&path, "gw.atomos.yaml"),
            &plain,
            run.path(),
            &asked,
            &output,
        )
        .expect_err("no signer answers in a unit test");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("the signer could not be asked for"), "{said}");
    }

    #[test]
    fn the_wires_are_captured_only_where_the_image_claims_them_encrypted_and_it_is_asked() {
        // Round 14's security scan: every frame is kept where there are
        // wires, the image claims what crosses them is encrypted, and the
        // claim is not left out -- decision table, one condition false at a
        // time.
        use std::collections::BTreeMap;
        let claims = "base:hostname\t4\thostname:1\tfile-equals\t/etc/hostname\tgw\n\
                      traffic:encrypted\t4\ttraffic:-\twires-encrypted\t-;over-tls;-\n";
        let claiming = wired("", claims, vec![wire("52:54:00:00:00:02", "lan")]);
        let nothing_left = BTreeMap::new();
        assert!(super::capturing(&claiming, &nothing_left));
        let left = BTreeMap::from([(super::WIRES.to_owned(), "left out".to_owned())]);
        assert!(!super::capturing(&claiming, &left));
        assert!(!super::capturing(
            &wired("", claims, Vec::new()),
            &nothing_left
        ));
        let silent = wired(
            "",
            "base:hostname\t4\thostname:1\tfile-equals\t/etc/hostname\tgw\n",
            vec![wire("52:54:00:00:00:02", "lan")],
        );
        assert!(!super::capturing(&silent, &nothing_left));
    }

    #[test]
    fn a_run_that_captured_nothing_answers_nothing_itself_and_reads_no_capture() {
        // Not captured: no answer, and no `card0.pcap` is looked for in a
        // run that has none.
        let directory = tempfile::tempdir().expect("a directory");
        let claiming = wired(
            "",
            "traffic:encrypted\t4\ttraffic:-\twires-encrypted\t-;over-tls;-\n",
            vec![wire("52:54:00:00:00:02", "lan")],
        );
        let answered =
            super::answered_here(&claiming, directory.path(), false).expect("nothing to read");
        assert!(answered.is_empty());
    }

    #[test]
    fn what_a_run_leaves_out_and_leaves_unbroken_is_each_claim_by_its_id() {
        // Q-187 and measurement 0073: an id leaves out the one claim, a
        // family every claim it begins; what is left out handed on as a line
        // each, what is left unbroken kept by the run alone.
        use crate::command_line::arguments::{LeftOut, Unbroken};
        let asking = crate::vault::Asking::new(true);
        let proofs = atomos_modulekit::proofs::Kept::new();
        let left_out = [LeftOut::Claims("base:hostname".to_owned())];
        let unbroken = [Unbroken("time:".to_owned())];
        let asked = super::super::Asked {
            left_out: &left_out,
            unbroken: &unbroken,
            ..asked_plainly(&asking, &proofs)
        };
        let carried = wired(
            "",
            "base:hostname\t4\thostname:1\tfile-equals\t/etc/hostname\tgw\n\
             time:nts\t4\ttime:-\tntp-answers\tptb\n\
             time:sync\t4\ttime:-\tntp-answers\tptb\n",
            Vec::new(),
        );
        let ((left, left_ids), kept) =
            super::chosen(&asked, &carried, "gw.efi").expect("both found");
        assert_eq!(
            left.into_iter().collect::<Vec<_>>(),
            [(
                "base:hostname".to_owned(),
                "left out: --leave-out base:hostname".to_owned()
            )]
        );
        assert_eq!(left_ids, "base:hostname\n");
        assert_eq!(
            kept.into_iter().collect::<Vec<_>>(),
            [
                ("time:nts".to_owned(), "time:".to_owned()),
                ("time:sync".to_owned(), "time:".to_owned())
            ]
        );
    }

    #[test]
    fn a_leave_out_or_unbroken_that_names_no_claim_is_refused_naming_the_image() {
        // A mistyped id would leave out nothing and ask what was meant to
        // be left: refused, with the image's name before the reason.
        use crate::command_line::arguments::{LeftOut, Unbroken};
        let asking = crate::vault::Asking::new(true);
        let proofs = atomos_modulekit::proofs::Kept::new();
        let carried = wired(
            "",
            "base:hostname\t4\thostname:1\tfile-equals\t/etc/hostname\tgw\n",
            Vec::new(),
        );
        let mistyped = [LeftOut::Claims("base:hostnme".to_owned())];
        let leaving = super::super::Asked {
            left_out: &mistyped,
            ..asked_plainly(&asking, &proofs)
        };
        assert_eq!(
            atomos_error::said(
                super::chosen(&leaving, &carried, "gw.efi")
                    .expect_err("names none")
                    .as_ref()
            ),
            "gw.efi: --leave-out base:hostnme leaves out none of the claims the image makes: \
             one id, or with `:` or `/` at its end every claim it begins"
        );
        let unbroken = [Unbroken("net:".to_owned())];
        let keeping = super::super::Asked {
            unbroken: &unbroken,
            ..asked_plainly(&asking, &proofs)
        };
        assert_eq!(
            atomos_error::said(
                super::chosen(&keeping, &carried, "gw.efi")
                    .expect_err("says none")
                    .as_ref()
            ),
            "gw.efi: --unbroken net: says none of the claims the image makes"
        );
    }
}
