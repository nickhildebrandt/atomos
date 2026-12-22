// SPDX-License-Identifier: Apache-2.0

//! One test of an image: whether it can be tested as asked, its boot beside the
//! prober and what the run answers itself, the claims it leaves out or does not
//! break, and the breaking run after it.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Result, anyhow, bail};
use atomos_cli::arguments::{LeftOut, Report};
use atomos_config::coverage::record;
use atomos_config::warnings::{self, Warning};
use atomos_output::Output;

use super::booting::asked_by_both;
use super::breaking::{broken_by, broken_summary};
use super::building::{prober, whole};
use super::connections::Windows;
use super::disturbing::{Disturbance, Disturbed};
use super::handing::{copied, devices, instance_root, logins, stood_for};
use super::report::{Answer, Broken, Claim};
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

    let mut windows = Windows::of(run, carried.wires.len(), capture);
    let (image_said, prober_said, disturbed) =
        boot.booted(run, false, |image, prober, providers| {
            asked_by_both(
                output,
                (&display, &disturbing, &left),
                carried,
                (run, &mut windows),
                (image, prober),
                providers,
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
    // Whether every claim held or not: a CI reads it either way -- a claim
    // that does not hold said before a report that could not be written.
    let written = reported(
        asked.report,
        (&display, carried),
        (&claims, started.elapsed()),
        &windows,
        output,
    );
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
    written?;
    came_back(output, &display, &disturbed, run)?;
    if breaking {
        broke(output, &boot, run, &prober_said)?;
    }
    super::building::passed(run)
}

/// The claim the run answers itself, of what crossed the wires (round 14's
/// security scan): neither daemon sees them.
pub(super) const WIRES: &str = "traffic:encrypted";

/// Each report `reports` asks for, of the run of `display` that answered
/// `claims` in `took`, whose captures stood at `windows` around each test of
/// the project's the prober asked.
fn reported(
    reports: &[Report],
    (display, carried): (&str, &Carried),
    (claims, took): (&[Claim], std::time::Duration),
    windows: &Windows,
    output: &Output,
) -> Result<()> {
    for asked in reports {
        match asked {
            Report::Junit(file) => whole(file, &report::junit(display, claims, took))
                .with_context(|| format!("writing the JUnit report to {}", file.display()))?,
            Report::Coverage(file) => seen(file, (display, carried), windows, output)?,
        }
    }
    Ok(())
}

/// What the run of `display` saw of the surface its configuration
/// declares -- the connections each of its ports took while a test of the
/// project's was asked, read from the captures before a run that passes
/// takes them away -- added to the record at `file`, which the command
/// began empty ([`super::begun`]); said where the run kept no capture.
fn seen(
    file: &Path,
    (display, carried): (&str, &Carried),
    windows: &Windows,
    output: &Output,
) -> Result<()> {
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
    let bytes = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let held = record::read(&bytes)
        .with_context(|| format!("reading the coverage record {}", file.display()))?;
    whole(file, &held.joined(connections).json())
        .with_context(|| format!("writing the coverage record to {}", file.display()))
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_cli::arguments::Report;
    use atomos_output::Output;

    use super::super::connections::Windows;
    use super::super::connections::tests::{begun, handshake};
    use super::super::tests::{wire, wired};

    /// A record an earlier machine of the same command wrote: `nas`'s.
    const HELD: &str = "{\n  \"connections\": [\n    {\n      \"machine\": \"nas\",\n      \
        \"test\": \"tests:shares\",\n      \"network\": \"home\",\n      \"port\": \"tcp/445\"\n    \
        }\n  ]\n}\n";

    /// A machine that names itself `gw`, as its image claims.
    const NAMED: &str = "base:microcode/revision\t2\tbase\tfile-contains\t/proc/cpuinfo\tmicrocode\n\
        system:hostname/file\t1\tname:3\tfile-equals\t/etc/hostname\tgw\n";

    #[test]
    fn a_coverage_record_gains_the_ports_a_run_saw_connected_while_a_test_was_asked() {
        // A state transition of the record a command began: an earlier
        // machine's connections, then this one's added -- the port the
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
        std::fs::write(&file, HELD).expect("written");
        let output = Output::new(false);
        super::reported(
            &[Report::Coverage(file.clone())],
            ("gw.atomos.yaml", &carried),
            (&[], Duration::ZERO),
            &windows,
            &output,
        )
        .expect("reported");
        assert_eq!(
            std::fs::read_to_string(&file).expect("read"),
            "{\n  \"connections\": [\n    {\n      \"machine\": \"gw\",\n      \
             \"test\": \"tests:releases\",\n      \"network\": \"home\",\n      \
             \"port\": \"tcp/80\"\n    },\n    {\n      \"machine\": \"nas\",\n      \
             \"test\": \"tests:shares\",\n      \"network\": \"home\",\n      \
             \"port\": \"tcp/445\"\n    }\n  ]\n}\n"
        );
    }

    #[test]
    fn a_coverage_record_is_kept_as_it_was_where_a_run_saw_nothing_or_could_not_be_read() {
        // Technique: equivalence partitioning over the run -- one that kept
        // no capture, a class's device that names itself at boot -- and over
        // the record -- malformed, a directory, in no directory. Oracle: the
        // record's documented form, unchanged, and the file each error
        // names.
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("coverage.json");
        let output = Output::new(false);
        let windows = Windows::default();
        let report = |file: &std::path::Path, claims: &str| {
            super::reported(
                &[Report::Coverage(file.to_owned())],
                ("gw.atomos.yaml", &wired("", claims, Vec::new())),
                (&[], Duration::ZERO),
                &windows,
                &output,
            )
        };
        std::fs::write(&file, HELD).expect("written");
        report(&file, NAMED).expect("nothing kept");
        assert_eq!(std::fs::read_to_string(&file).expect("read"), HELD);
        report(&file, "").expect("a class's device");
        assert_eq!(std::fs::read_to_string(&file).expect("read"), HELD);
        std::fs::write(&file, "[]").expect("written");
        let refused = report(&file, NAMED).expect_err("malformed");
        let refused = atomos_error::said(refused.as_ref());
        assert!(refused.starts_with(&format!("reading the coverage record {}: ", file.display())));
        let unread = report(directory.path(), NAMED).expect_err("a directory");
        let unread = atomos_error::said(unread.as_ref());
        assert!(unread.starts_with(&format!("reading {}: ", directory.path().display())));
        let nowhere = directory.path().join("absent").join("coverage.json");
        let unwritten = report(&nowhere, NAMED).expect_err("no directory");
        let unwritten = atomos_error::said(unwritten.as_ref());
        assert!(unwritten.starts_with(&format!("reading {}: ", nowhere.display())));
        // Written where it was read: a record that cannot be written whole.
        let locked = directory.path().join("locked");
        std::fs::create_dir(&locked).expect("a directory");
        let held = locked.join("coverage.json");
        std::fs::write(&held, HELD).expect("written");
        std::fs::create_dir(locked.join("coverage.json.partial")).expect("in the way");
        let unwritten = report(&held, NAMED).expect_err("not written");
        let unwritten = atomos_error::said(unwritten.as_ref());
        assert!(unwritten.starts_with(&format!(
            "writing the coverage record to {}: ",
            held.display()
        )));
    }

    #[test]
    fn a_run_captures_its_cards_where_the_image_claims_they_carry_nothing_in_the_clear() {
        // Technique: decision table over the three conditions of a capture
        // -- wires, the claim of what crosses them, the claim not left out.
        // Oracle: the rule `capturing` states, a capture only where every
        // condition holds.
        let claimed = format!("{}\t1\tbase\tcaptured\n", super::WIRES);
        let wires = || vec![wire("52:54:00:a1:00:00", "home")];
        let left = std::collections::BTreeMap::from([(super::WIRES.to_owned(), "x".to_owned())]);
        let none = std::collections::BTreeMap::new();
        for (carried, left, captured) in [
            (wired("", &claimed, wires()), &none, true),
            (wired("", &claimed, wires()), &left, false),
            (wired("", NAMED, wires()), &none, false),
            (wired("", &claimed, Vec::new()), &none, false),
        ] {
            assert_eq!(super::capturing(&carried, left), captured, "{left:?}");
        }
    }

    #[test]
    fn a_run_answers_what_crossed_its_wires_from_the_captures_it_kept() {
        // Technique: equivalence partitioning over the run -- no capture
        // kept, a clean capture, one missing, one not pcap's, a card no
        // address names. Oracle: pcap's and TCP's formats, of which the
        // capture is built -- a handshake says nothing in the clear -- and
        // the file each error names.
        let directory = tempfile::tempdir().expect("a directory");
        let run = directory.path();
        let carried = |card: &str| {
            wired(
                "",
                NAMED,
                vec![super::super::plan::Wire {
                    card: card.to_owned(),
                    ..wire("52:54:00:a1:00:00", "home")
                }],
            )
        };
        let machine = carried("52:54:00:a0:00:00");
        assert!(
            super::answered_here(&machine, run, false)
                .expect("nothing kept")
                .is_empty()
        );
        let capture = run.join("card0.pcap");
        let missing = super::answered_here(&machine, run, true).expect_err("no capture");
        assert_eq!(
            atomos_error::said(missing.as_ref()),
            format!(
                "reading {}: No such file or directory (os error 2)",
                capture.display()
            )
        );
        std::fs::write(&capture, [begun(), handshake(80, None)].concat()).expect("written");
        assert_eq!(
            super::answered_here(&machine, run, true).expect("read"),
            std::collections::BTreeMap::from([(super::WIRES.to_owned(), super::Answer::Held)])
        );
        let unnamed = super::answered_here(&carried("a card"), run, true).expect_err("no card");
        assert_eq!(
            atomos_error::said(unnamed.as_ref()),
            "\"a card\" is no hardware address"
        );
        std::fs::write(&capture, b"not a capture of anything").expect("written");
        let unread = super::answered_here(&machine, run, true).expect_err("not pcap's");
        assert_eq!(
            atomos_error::said(unread.as_ref()),
            format!("{}: not a pcap capture", capture.display())
        );
    }

    #[test]
    fn each_report_asked_is_written_and_nothing_where_none_is() {
        // Technique: equivalence partitioning over the reports asked: none,
        // JUnit and a coverage record together, and JUnit to a file that
        // cannot be written. Oracle: JUnit's XML declaration that opens the
        // report, the record's serialised form, and the file named in the
        // error.
        let directory = tempfile::tempdir().expect("a directory");
        let output = Output::new(false);
        let windows = Windows::default();
        let carried = wired("", NAMED, Vec::new());
        let report = |reports: &[Report]| {
            super::reported(
                reports,
                ("gw.atomos.yaml", &carried),
                (&[], Duration::ZERO),
                &windows,
                &output,
            )
        };
        report(&[]).expect("nothing asked");
        let file = directory.path().join("junit.xml");
        let record = directory.path().join("coverage.json");
        std::fs::write(&record, HELD).expect("written");
        // Each in its turn: the JUnit report after the record, and the
        // record after the JUnit report, whose error is the record's.
        report(&[
            Report::Coverage(record.clone()),
            Report::Junit(file.clone()),
        ])
        .expect("both written");
        assert!(
            std::fs::read_to_string(&file)
                .expect("read")
                .starts_with("<?xml")
        );
        assert_eq!(std::fs::read_to_string(&record).expect("read"), HELD);
        let unread = report(&[
            Report::Junit(file.clone()),
            Report::Coverage(directory.path().to_owned()),
        ])
        .expect_err("a directory");
        assert!(
            atomos_error::said(unread.as_ref())
                .starts_with(&format!("reading {}: ", directory.path().display()))
        );
        let nowhere = directory.path().join("absent").join("junit.xml");
        let unwritten = report(&[Report::Junit(nowhere.clone())]).expect_err("no directory");
        let unwritten = atomos_error::said(unwritten.as_ref());
        assert!(unwritten.starts_with(&format!(
            "writing the JUnit report to {}: ",
            nowhere.display()
        )));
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
