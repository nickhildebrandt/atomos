// SPDX-License-Identifier: Apache-2.0

//! One test of an image: whether it can be tested as asked, its boot beside the
//! prober and what the run answers itself, the claims it leaves out or does not
//! break, and the breaking run after it.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context as _, Result, anyhow, bail};
use atomos_cli::arguments::{LeftOut, Report};
use atomos_config::warnings::{self, Warning};
use atomos_output::Output;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use super::booting::asked_by_both;
use super::breaking::{broken_by, broken_summary};
use super::building::prober;
use super::disturbing::{Disturbance, Disturbed};
use super::handing::{copied, devices, instance_root, logins, stood_for};
use super::report::{Answer, Broken};
use super::{
    Asked, Beside, Boot, Carried, disturbing, enrolling, leaving, plan, prober_doubts_itself,
    report, stand_in, summary, traffic,
};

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

/// Test the image at `path`, called `display`, with what it `carried`: booted
/// beside the prober in `run`, every claim asked and summed up, a failure
/// where one did not hold, and the breaking run after it where it breaks.
pub(super) fn tested(
    (path, display): (&Path, &str),
    carried: &Carried,
    run: &Path,
    asked: &Asked<'_>,
    output: &Output,
) -> Result<()> {
    let started = std::time::Instant::now();
    let display = display.to_owned();
    can_be_tested(&display, carried, asked.neighbours.is_empty())?;
    let breaking = breaks(asked, carried, &display, output);
    let enrolled = enrolling::told(asked.building.keys, (&display, carried), output)?;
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
    let stood = stood_for(carried, shadow.as_ref(), (&display, asked.hub))?;
    // The files its tests place, read from the project before anything
    // boots, and said (roadmap M3.151).
    let laid = super::fixtures::noted(&carried.world, asked.sources, (&display, output))?;
    let boot = Boot {
        path,
        display: &display,
        carried,
        root: &root,
        testd: super::fixtures::Daemon::of(&testd, &laid),
        shadow: shadow.as_ref(),
        prober: prober.as_ref(),
        keys: Beside {
            authority: authority.as_deref(),
            devices: devices.as_deref(),
            logins: logins.as_deref(),
            stood: Some(&stood),
            left_out: (!left_ids.is_empty()).then_some(left_ids.as_str()),
            unbroken: (!unbroken_ids.is_empty()).then_some(unbroken_ids.as_str()),
            ..Beside::default()
        },
        unbroken: &unbroken,
        enrolled: &enrolled,
        memory: asked.memory,
        disturbing: &disturbing,
        capture,
        neighbours: asked.neighbours,
        found: asked.found,
    };

    let (image_said, prober_said, disturbed) =
        boot.booted(run, false, |image, prober, providers, links| {
            asked_by_both(
                output,
                (&display, &disturbing, &left),
                carried,
                run,
                (image, prober),
                (providers, links),
            )
        })?;
    let said = (image_said.as_str(), prober_said.as_str());
    let here = answered_here(carried, run, capture)?;
    let claims = report::answers(&carried.claims, said, (&left, &here));
    let failed = claims
        .iter()
        .filter(|claim| matches!(claim.answer, Answer::Failed(_)))
        .count();
    output.summary(&summary(&display, plan::networks(&carried.wires), &claims));
    // Whether every claim held or not: a CI reads it either way.
    if let Some(Report::Junit(file)) = asked.report {
        reported(file, &report::junit(&display, &claims, started.elapsed()))?;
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
    super::building::passed(run)
}

/// The claim the run answers itself, of what crossed the wires (round 14's
/// security scan): neither daemon sees them.
pub(super) const WIRES: &str = "traffic:encrypted";

/// The JUnit report `junit` written to `file` whole, or not at all: one
/// cut short by a full disk would read as a run of fewer claims
/// ([`replace`]).
///
/// # Errors
///
/// What the file system said, naming the report.
fn reported(file: &Path, junit: &str) -> Result<()> {
    replace(
        file,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut new| new.write_all(junit.as_bytes()),
    )
    .with_context(|| format!("writing the JUnit report to {}", file.display()))
}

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
pub(super) fn lines_of<'a>(ids: impl Iterator<Item = &'a String>) -> String {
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
    let said = boot.booted(&at, true, |image, prober, _, _| {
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
            "{display} did not hold through, or come back whole from, {lost} of what was done \
             to it; what both machines said is kept in {}",
            run.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::super::tests::{asked_plainly, wire, wired};
    use super::reported;

    /// Verifies: REQ-FILE-1, REQ-FILE-3 for the JUnit report. Technique:
    /// equivalence partitioning -- a report made, replaced by a shorter
    /// one, and one whose name a directory holds. Oracle: specification --
    /// each read back whole, readable by all as every report; the refusal
    /// names the report and leaves the directory as it was.
    #[test]
    fn a_junit_report_is_written_whole_or_said_with_its_name() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-reported-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = directory.path().join("junit.xml");
        for junit in ["<testsuites>two claims</testsuites>", "<testsuites/>"] {
            reported(&file, junit).expect("reported");
            assert_eq!(std::fs::read_to_string(&file).expect("read"), junit);
            let mode = std::fs::metadata(&file)
                .expect("there")
                .permissions()
                .mode();
            assert_eq!(mode & 0o7777, 0o644);
        }
        let taken = directory.path().join("taken.xml");
        std::fs::create_dir_all(taken.join("inside")).expect("a directory in its place");
        let said = format!(
            "{:#}",
            reported(&taken, "<testsuites/>").expect_err("refused")
        );
        assert!(
            said.starts_with(&format!("writing the JUnit report to {}", taken.display())),
            "{said}"
        );
        assert!(taken.join("inside").is_dir());
    }

    #[test]
    fn an_image_made_for_a_test_already_is_never_broken_and_one_that_ships_is_as_asked() {
        // Q-239: the breaking run as asked -- but for an image a test was
        // made from already, which cannot be made into one that breaks.
        let asking = crate::vault::Asking::new(true);
        let output = atomos_output::Output::new(false);
        let shipped = wired("", "", Vec::new());
        let fitted = super::super::Carried {
            fitted: true,
            ..wired("", "", Vec::new())
        };
        let asked = asked_plainly(&asking);
        assert!(super::breaks(&asked, &shipped, "gw.efi", &output));
        assert!(!super::breaks(&asked, &fitted, "gw.efi", &output));
        let unbroken = super::super::Asked {
            breaking: false,
            ..asked_plainly(&asking)
        };
        assert!(!super::breaks(&unbroken, &shipped, "gw.efi", &output));
    }

    #[test]
    fn an_end_of_a_link_is_tested_only_with_its_project() {
        // The other end of the link answers what it carries: tested alone,
        // it is refused, naming the link; beside its project, it is not.
        let end = wired(
            "",
            "links:carries/berlin-hamburg\tlan\n",
            vec![wire("52:54:00:00:00:02", "lan")],
        );
        let said = format!(
            "{:#}",
            super::can_be_tested("gw.atomos.yaml", &end, true).expect_err("alone")
        );
        assert_eq!(
            said,
            "gw.atomos.yaml is an end of the link \"berlin-hamburg\", whose other end only its \
             project's test boots beside it: test the machine as a machine of its project"
        );
        assert!(super::can_be_tested("gw.atomos.yaml", &end, false).is_ok());
        let alone = wired("", "base:hostname\tgw\n", Vec::new());
        assert!(super::can_be_tested("gw.atomos.yaml", &alone, true).is_ok());
    }
}
