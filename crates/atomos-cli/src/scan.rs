// SPDX-License-Identifier: Apache-2.0

//! `atomos scan`: what each image's bill of materials names, held to what
//! Debian's security tracker, OSV, NVD, CISA's catalogue of known exploited
//! vulnerabilities and FIRST's scores of exploitation say
//! ([the scan](../../../docs/build/scan.md)).
//!
//! Run where images are built, never on a device (round 16). The feeds are
//! fetched where they changed and kept in the cache -- live, always, as
//! round 16 decided -- and `--feeds <REPORT>` takes exactly those an earlier
//! report names, by their digests, to reproduce it, and says so. Each image
//! is a table of its findings, most severe first, or with `--json` one
//! report of every image in the one envelope of every answer.
//!
//! It is the software-advisory step on a finished image ([decision
//! 0162](../../../docs/decisions/0162-one-software-advisory-step.md)): each
//! finding at Q-479's level, weighed by the risk analysis of the machine
//! `--machine` names, whose file acknowledges its warnings.
//! An error, or a warning the file does not acknowledge, holds the image
//! back: it exits with [`WITHHELD`]. An acknowledgement changes nothing of the image:
//! the step alone runs again. A scan that could not assess what it exists to
//! assess, took feeds older than a day, or feeds whose content is older
//! than its publisher ever leaves it -- frozen at their source, however
//! recently fetched -- holds no verdict: it exits with
//! [`INCOMPLETE`], never with a pass ([decision
//! 0075](../../../docs/decisions/0075-the-vulnerability-scan.md), [decision
//! 0147](../../../docs/decisions/0147-a-feed-is-current-by-its-content.md)).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context as _, Error};
use atomos_cache::collection::Policy;
use atomos_cache::lease::Lease;
use atomos_cache::roots::{Anchor, Registration};
use atomos_cache::usage::Usage;
use atomos_config::warnings::{self, Said, Warning};
use atomos_output::{Output, Summary};
use atomos_scan::browser::Lag;
use atomos_scan::feeds::{Addresses, Kept};
use atomos_scan::fetch::{Keeper, Taken, Taking};
use atomos_scan::finding::{Affected, Maintenance, Status, Vulnerability};
use atomos_scan::level::{self, Weighing};
use atomos_scan::report::{self, Image, Report};
use atomos_scan::scanning::{self, Scanned};
use atomos_scan::verdict::{self, Verdict};
use atomos_scan::{principles, step};

use crate::command_line::arguments::ScanArguments;
use crate::reading::Reading;

/// What `atomos scan` exits with when the software-advisory step holds an
/// image back -- an error, or a warning its machine's file does not
/// acknowledge: what is wrong with the subject -- the code roadmap M3.42
/// gives every command for it -- distinct from a scan that could not be made
/// (1) and a usage error (2).
pub(crate) const WITHHELD: u8 = 4;

/// What `atomos scan` exits with when it holds no verdict on all it was
/// given: something it exists to assess was not, or its feeds are older
/// than a day or frozen at their source. Never a pass, and below a finding
/// that holds an image back.
pub(crate) const INCOMPLETE: u8 = 3;

/// `atomos scan`, with what it is told: what it exits with.
///
/// # Errors
///
/// A bill of materials that cannot be read or scanned, or a feed that
/// cannot be fetched, is not kept or does not read.
pub(crate) fn command(arguments: &ScanArguments, output: &Output) -> Result<ExitCode, Error> {
    let machine = machine(arguments, output)?;
    let taking = taking(arguments.feeds.as_deref())?;
    let root = crate::program::cache_root(arguments.cache.as_ref())?;
    let cap = crate::cache::operator_cap(arguments.cache_size)?;
    // Held while the feeds are taken, as a build holds what it uses.
    let anchor = anchored(arguments.feeds.as_deref());
    let _lease = Lease::taken(&root, Some(&anchor), None).context("opening the cache")?;
    let usage = Usage::new();
    let keeper = Keeper::open(
        &root.join(atomos_cache::places::SCAN),
        &usage,
        atomos_https::Client::new(atomos_https::policy::SCAN),
        Addresses::default(),
    )
    .context("opening where the feeds are kept")?;
    let (scanned, report, taken) = scanned(&arguments.bills, &keeper, &taking, output)?;
    crate::cache::registered(&root, &anchor, &usage.used(), Registration::Replacing)?;
    let collected = atomos_cache::places::domain(&root).collect(&Policy::reached(cap));
    let weighing = machine
        .as_ref()
        .map_or(Weighing::UNKNOWN, |(_, config)| Weighing::of(config));
    let raised: Vec<Warning> = report
        .images
        .iter()
        .zip(&scanned)
        .flat_map(|(image, one)| {
            let held = principles::held(&one.bill, principles::AGAINST_PRINCIPLES);
            step::raised(image, weighing, &held)
        })
        .collect();
    let now = std::time::SystemTime::now();
    let every = whole(&taking, verdict::judged(&report, &taken, now, &[]).verdict);
    let stepped = match &machine {
        Some((_, config)) => {
            let kept = warnings::unanswered_of_the_image(config, &raised);
            if !every && kept > 0 {
                output.note(&format!(
                    "{kept} acknowledgement(s) of the image's findings answer nothing in this \
                     run, which did not hold every image whole to today's feeds: kept, as a run \
                     that does refuses them"
                ));
            }
            warnings::said_of_the_image(config, raised, every)
        }
        None => raised.into_iter().map(unanswered).collect(),
    };
    let judged = verdict::judged(&report, &taken, now, &stepped);
    let mut said: Vec<Said> = judged
        .warnings
        .into_iter()
        .chain(reproduction(arguments.feeds.as_deref(), &taking))
        .map(unanswered)
        .collect();
    said.extend(stepped.iter().cloned());
    if arguments.json {
        atomos_output::answer(&report.json(&said).context("writing the report as JSON")?);
    } else {
        for image in &report.images {
            output.summary(&table(image, weighing));
        }
        output.summary(&fed(&report));
    }
    output.note(&format!(
        "the cache: {}",
        crate::cache::said(collected.as_ref())
    ));
    for one in said.iter().filter(|one| !warnings::stops(one)) {
        match &one.because {
            Some(because) => output.acknowledged(one.warning.entry, because),
            None => output.finding(one.warning.entry, &one.warning.text),
        }
    }
    Ok(match judged.verdict {
        Verdict::Holds => ExitCode::SUCCESS,
        Verdict::Incomplete => {
            output.note("the scan holds no verdict on all it was given: it exits with 3");
            ExitCode::from(INCOMPLETE)
        }
        Verdict::Withheld => {
            withheld(machine.as_ref(), &stepped, output);
            ExitCode::from(WITHHELD)
        }
    })
}

/// The machine `--machine` names of the project, read and checked as a
/// build reads it, and how it is named: none where none is named.
///
/// # Errors
///
/// A machine named for more than one image, a name that is no machine's of
/// the project, or a project or machine's file that does not read.
fn machine(
    arguments: &ScanArguments,
    output: &Output,
) -> Result<Option<(String, atomos_config::schema::Config)>, Error> {
    let Some(name) = &arguments.machine else {
        return Ok(None);
    };
    let bills = arguments.bills.len();
    anyhow::ensure!(
        bills == 1,
        "a machine is named for one image, and {bills} bills of materials are given: name \
         one machine and its image's bill"
    );
    let places = crate::reading::places(arguments.project.as_deref())?;
    let place = crate::reading::chosen(places, std::slice::from_ref(name))?
        .into_iter()
        .next()
        .context("a project names each machine once")?;
    let route = output.route(format!("Read {}", place.file().display()));
    let reading = Reading::on(&route);
    let (display, read) = crate::reading::checked(&place, &route, &reading)?;
    Ok(Some((display, read.config)))
}

/// Whether a scan that took its feeds as `taking` says and judged its
/// images as `verdict` held every image whole to today's feeds: only then
/// does the step know that nothing raises what an acknowledgement names --
/// never on an incomplete image, nor on a reproduction of an earlier
/// report, whose feeds are not today's.
fn whole(taking: &Taking, verdict: Verdict) -> bool {
    matches!(taking, Taking::Live) && verdict == Verdict::Holds
}

/// `warning`, as said where no machine's file can acknowledge it.
fn unanswered(warning: Warning) -> Said {
    Said {
        warning,
        because: None,
        lapsed: None,
    }
}

/// What the step says of the findings in `stepped` that hold an image
/// back: each with the acknowledgement to copy into the machine's file,
/// where one is named -- as a build says it (decision 0154) -- and else
/// each as it is, with how to name the file that acknowledges it.
fn withheld(
    machine: Option<&(String, atomos_config::schema::Config)>,
    stepped: &[Said],
    output: &Output,
) {
    if let Some((display, config)) = machine {
        // Withheld: a stop is among them, so the build's own words hold it.
        let stops = warnings::held(display, config, stepped)
            .err()
            .map_or_default(|error| error.diagnostics());
        for stop in stops {
            output.finding(stop.entry, &stop.message);
        }
    } else {
        for one in stepped.iter().filter(|one| warnings::stops(one)) {
            output.finding(one.warning.entry, &one.warning.text);
        }
        output.note(
            "no machine's file is named to acknowledge a warning in, and no machine is \
             weighed: every finding is held as on the most exposed -- name the image's \
             machine with --machine",
        );
    }
    output.note("the software-advisory step holds the image back: it exits with 4");
}

/// The notice a scan that took the feeds the report at `feeds` names
/// gives, as `taking` says it took them; none for a scan that fetched.
fn reproduction(feeds: Option<&Path>, taking: &Taking) -> Option<Warning> {
    match (feeds, taking) {
        (Some(path), Taking::Pinned(pinned)) => Some(reproduced(path, pinned)),
        _ => None,
    }
}

/// The notice that a scan took exactly the feeds the report at `path`
/// names, `pinned`, and fetched none.
fn reproduced(path: &Path, pinned: &[Kept]) -> Warning {
    let fetched: std::collections::BTreeSet<&str> =
        pinned.iter().map(|kept| kept.fetched.as_str()).collect();
    let when = match (fetched.first(), fetched.last()) {
        (Some(first), Some(last)) if first != last => format!(", fetched {first} to {last}"),
        (Some(first), _) => format!(", fetched {first}"),
        _ => String::new(),
    };
    Warning::new(
        &warnings::FEEDS_REPRODUCED,
        format!(
            "the feeds of {}{when}: a reproduction of that report, not an assessment of today",
            path.display()
        ),
    )
}

/// How the feeds are taken: exactly those the report `feeds` names, or
/// fetched.
fn taking(feeds: Option<&Path>) -> Result<Taking, Error> {
    let Some(path) = feeds else {
        return Ok(Taking::Live);
    };
    let text =
        std::fs::read(path).with_context(|| format!("reading the report {}", path.display()))?;
    let pinned = report::read(&text)
        .with_context(|| format!("taking the feeds {} names", path.display()))?;
    Ok(Taking::Pinned(pinned))
}

/// The bills `bills` read, the report of their scan, the feeds taken from
/// `keeper` as `taking` says, each step on the route; and every feed as it
/// was taken.
fn scanned(
    bills: &[PathBuf],
    keeper: &Keeper,
    taking: &Taking,
    output: &Output,
) -> Result<(Vec<Scanned>, Report, Vec<Taken>), Error> {
    let route = output.route("Scan");
    let scanned = route.step(
        if bills.len() == 1 {
            "Read the bill of materials".to_owned()
        } else {
            format!("Read {} bills of materials", bills.len())
        },
        || -> Result<Vec<Scanned>, Error> {
            bills
                .iter()
                .map(|path| {
                    let text = std::fs::read(path)
                        .with_context(|| format!("reading {}", path.display()))?;
                    Ok(Scanned::read(&path.display().to_string(), &text)?)
                })
                .collect()
        },
    )?;
    let verb = verb(taking);
    let feeds = route.step(
        format!("{verb} Debian's tracker, OSV, CISA's KEV and FIRST's EPSS"),
        || {
            keeper.feeds(
                &scanning::ecosystem(&scanned),
                &scanning::packages(&scanned),
                &scanning::crates(&scanned),
                taking,
            )
        },
    )?;
    let found = route.step("Match the packages", || -> Result<_, Error> {
        Ok(scanning::matched(&scanned, &feeds))
    })?;
    let (wanted, years) = scanning::wanted(&found);
    let (assessments, assessing) = route.step(
        format!(
            "{verb} NVD's assessments, {} {}",
            years.len(),
            plural(years.len(), "year")
        ),
        || keeper.assessments(&wanted, &years, taking),
    )?;
    // What an image's browser is held to, where an image holds one.
    let releases = if scanning::holds_a_browser(&scanned) {
        Some(
            route.step(format!("{verb} Google's releases of Chromium"), || {
                keeper.releases(taking)
            })?,
        )
    } else {
        None
    };
    let report = scanning::reported(
        &scanned,
        found,
        (&assessments, &assessing),
        &feeds,
        releases.as_ref(),
    );
    let taken = feeds
        .taken
        .into_iter()
        .chain(assessing)
        .chain(releases.map(|releases| releases.taken))
        .collect();
    Ok((scanned, report, taken))
}

/// What a step does with the feeds, taken as `taking` says: fetch them, or
/// take them as they are kept.
fn verb(taking: &Taking) -> &'static str {
    match taking {
        Taking::Live => "Fetch",
        Taking::Pinned(_) => "Take",
    }
}

/// `word`, as many as `count` are.
fn plural(count: usize, word: &str) -> String {
    if count == 1 {
        word.to_owned()
    } else {
        format!("{word}s")
    }
}

/// What a scan found of `image`, as a table: the image, its counts, every
/// finding most severe first -- each at its level and of its severity on
/// the machine `weighing` weighs, the rating its sources give it beside --
/// the packages they are of, the advisories of its crates that are no
/// vulnerability, and what could not be assessed. The version that fixes a
/// finding is last, where a long one has the room the rest leave.
fn table(image: &Image, weighing: Weighing) -> Summary {
    let name = image
        .image
        .as_ref()
        .map_or(image.bill_of_materials.as_str(), |described| {
            described.name.as_str()
        });
    let mut summary = Summary::new(format!("Scan of {name}"));
    summary.row(["Bill of materials", image.bill_of_materials.as_str()]);
    if let Some(release) = &image.release {
        summary.row(["Debian", release.as_str()]);
    }
    let assessed = image.assessed;
    summary.row([
        "Assessed".to_owned(),
        format!(
            "{} source {}, {} {}",
            assessed.source_packages,
            plural(assessed.source_packages, "package"),
            assessed.crates,
            plural(assessed.crates, "crate")
        ),
    ]);
    let counts = image.counts;
    summary.row([
        "Found".to_owned(),
        format!(
            "{} critical, {} high, {} medium, {} low, {} negligible, {} unknown",
            counts.critical,
            counts.high,
            counts.medium,
            counts.low,
            counts.negligible,
            counts.unknown
        ),
    ]);
    if !image.vulnerabilities.is_empty() {
        summary.section("Vulnerabilities");
        summary.row([
            "LEVEL",
            "SEVERITY",
            "RATING",
            "VULNERABILITY",
            "PACKAGE",
            "EXPLOITED",
            "EPSS",
            "FIXED IN",
        ]);
        for vulnerability in &image.vulnerabilities {
            summary.row(row(vulnerability, weighing));
        }
        summary.section("Packages");
        for (package, found) in packages(&image.vulnerabilities) {
            // An upstream release atomos built, and a crate, are said as
            // what they are.
            let version = match &package.upstream {
                Some(project) => format!("{project} {}", package.version),
                None if package.ecosystem == atomos_security_documents::osv::CRATES_IO => {
                    format!("crate {}", package.version)
                }
                None => package.version.clone(),
            };
            summary.row([
                package.name.clone(),
                version,
                format!("{found} {}{}", plural(found, "finding"), held_by(package)),
            ]);
        }
    }
    let excepted: Vec<[String; 2]> = image.vulnerabilities.iter().filter_map(excepted).collect();
    if !excepted.is_empty() {
        summary.section("Not urgent: the distribution's word on its build");
        for row in excepted {
            summary.row(row);
        }
    }
    if !image.maintenance.is_empty() {
        summary.section("Maintenance: advisories of no vulnerability");
        summary.row(["KIND", "ADVISORY", "PACKAGE", "GITHUB'S RATING", "FIXED IN"]);
        for advised in &image.maintenance {
            summary.row(maintained(advised));
        }
    }
    if !image.browsers.is_empty() {
        summary.section("Browsers: behind their makers' newest release");
        for lag in &image.browsers {
            summary.row(browsed(lag));
        }
    }
    if !image.unassessed.is_empty() {
        summary.section("Not assessed");
        for unassessed in &image.unassessed {
            summary.row([unassessed.component.as_str(), unassessed.why.as_str()]);
        }
    }
    summary
}

/// Which of the image's packages hold `package`, as its row says it: built
/// from it or carrying it -- nothing where the bill names none, a crate of
/// no program's.
fn held_by(package: &Affected) -> String {
    let held: Vec<&str> = package
        .binaries
        .iter()
        .chain(&package.carried_by)
        .map(String::as_str)
        .collect();
    if held.is_empty() {
        String::new()
    } else {
        format!(", held by {}", held.join(", "))
    }
}

/// Each package `vulnerabilities` are of, in the order its first is listed
/// in, and how many are of it.
fn packages(vulnerabilities: &[Vulnerability]) -> Vec<(&Affected, usize)> {
    let mut packages: Vec<(&Affected, usize)> = Vec::new();
    for vulnerability in vulnerabilities {
        match packages
            .iter_mut()
            .find(|(package, _)| **package == vulnerability.package)
        {
            Some((_, found)) => *found += 1,
            None => packages.push((&vulnerability.package, 1)),
        }
    }
    packages
}

/// One finding, as a row of the table, at its level and severity on the
/// machine `weighing` weighs.
fn row(vulnerability: &Vulnerability, weighing: Weighing) -> [String; 8] {
    let levelled = level::levelled(vulnerability, weighing);
    [
        levelled.level.word().to_owned(),
        levelled.severity.word().to_owned(),
        vulnerability.rating.word().to_owned(),
        vulnerability.id.clone(),
        vulnerability.package.name.clone(),
        vulnerability
            .exploited
            .as_ref()
            .map_or_else(|| "no".to_owned(), |exploited| exploited.added.clone()),
        vulnerability.epss.map_or_else(
            || "-".to_owned(),
            |likelihood| {
                let tenths = (u64::from(likelihood.probability) + 50) / 100;
                format!("{}.{}%", tenths / 10, tenths % 10)
            },
        ),
        match (&vulnerability.fixed, vulnerability.status) {
            (Some(fixed), _) => fixed.clone(),
            (None, Status::Undetermined) => "undetermined".to_owned(),
            (None, _) => "not yet".to_owned(),
        },
    ]
}

/// How far a browser is behind its maker, as a row of the table: the
/// browser at its version, and what it lacks -- or that it lacks nothing --
/// against its maker's newest release of the channel, on the day the
/// listing was fetched.
fn browsed(lag: &Lag) -> [String; 2] {
    let newest = format!(
        "{} {} of {}",
        lag.channel, lag.newest.version, lag.newest.day
    );
    let said = match &lag.behind {
        None => format!("current on {}: {newest}", lag.of),
        Some(behind) => format!(
            "{} on {}: {} behind {newest}, since {} of {}",
            behind.level.word(),
            lag.of,
            behind.distance(),
            behind.since.version,
            behind.since.day
        ),
    };
    [format!("{} {}", lag.browser, lag.version), said]
}

/// A finding a KEV listing or a CVSS score would make urgent and the
/// distribution's word on its build does not ([`Vulnerability::exception`]),
/// as a row of the table: its name, and why; none for any other.
fn excepted(vulnerability: &Vulnerability) -> Option<[String; 2]> {
    let why = vulnerability.exception()?;
    Some([vulnerability.id.clone(), why])
}

/// One advisory of maintenance, as a row of the table: what it is, its
/// name, the crate at its version, the rating a mirror of it gives, and the
/// version beyond it.
fn maintained(advised: &Maintenance) -> [String; 5] {
    [
        advised.informational.clone(),
        advised.id.clone(),
        format!("{} {}", advised.package.name, advised.package.version),
        advised
            .rating
            .map_or_else(|| "-".to_owned(), |rating| rating.word().to_owned()),
        advised
            .fixed
            .clone()
            .unwrap_or_else(|| "not yet".to_owned()),
    ]
}

/// The feeds a scan took, as a table: each by its name, when it was
/// fetched, the moment its content is of and its digest -- what `--feeds`
/// takes again.
fn fed(report: &Report) -> Summary {
    let mut summary = Summary::new("Feeds: fetched, of, and their SHA-256");
    for kept in &report.feeds {
        summary.row([
            kept.feed.as_str(),
            kept.fetched.as_str(),
            kept.dated.as_deref().unwrap_or("-"),
            kept.sha256.as_str(),
        ]);
    }
    summary
}

/// What the feeds a scan took are kept for: a fetch's, the named root
/// `scan`, which the next fetch replaces; a reproduction's, the report it
/// reproduces, at `feeds` -- one root a report, which lives as long as the
/// report holds what it holds, and no fetch ends. NVD's and OSV's feeds
/// cannot be fetched again as they were: a report somebody keeps keeps
/// them. A report a fetch wrote is kept with `atomos cache keep`.
fn anchored(feeds: Option<&Path>) -> Anchor {
    feeds.map_or_else(
        || Anchor::Named(atomos_cache::places::SCAN.to_owned()),
        |report| Anchor::File(report.to_owned()),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_scan::feeds::epss::Likelihood;
    use atomos_scan::feeds::kev::Exploited;
    use atomos_scan::feeds::tracker::Urgency;
    use atomos_scan::fetch::Taking;
    use atomos_scan::finding::{Affected, Debian, Maintenance, Rating, Status, Vulnerability};
    use atomos_scan::level::Weighing;
    use atomos_scan::verdict::Verdict;

    use super::{
        anchored, browsed, excepted, held_by, maintained, plural, reproduced, reproduction, row,
        taking, verb, whole,
    };

    fn found(status: Status, fixed: Option<&str>) -> Vulnerability {
        Vulnerability {
            id: "CVE-2024-6387".to_owned(),
            aliases: BTreeSet::new(),
            package: Affected {
                ecosystem: "Debian:13".to_owned(),
                name: "openssh".to_owned(),
                version: "1:9.2p1-2".to_owned(),
                upstream: None,
                binaries: BTreeSet::new(),
                carried_by: BTreeSet::new(),
            },
            status,
            fixed: fixed.map(str::to_owned),
            rating: Rating::High,
            cvss: None,
            exploited: None,
            epss: None,
            debian: None,
            advisory: None,
            description: String::new(),
            sources: BTreeSet::new(),
        }
    }

    #[test]
    fn a_package_is_said_held_by_what_holds_it_and_by_nothing_where_nothing_does() {
        let mut package = found(Status::Fixable, None).package;
        package.binaries = BTreeSet::from(["openssh-server".to_owned()]);
        package.carried_by = BTreeSet::from(["a-program".to_owned()]);
        assert_eq!(held_by(&package), ", held by openssh-server, a-program");
        // A crate the bill names within no program.
        package.binaries.clear();
        package.carried_by.clear();
        assert_eq!(held_by(&package), "");
    }

    #[test]
    fn a_finding_is_a_row_of_what_mends_it_and_how_likely_it_is_exploited() {
        let mut fixable = found(Status::Fixable, Some("1:9.7p1-7"));
        fixable.exploited = Some(Exploited {
            added: "2026-11-02".to_owned(),
            due: None,
            ransomware: false,
        });
        fixable.epss = Some(Likelihood {
            probability: 43_180,
            percentile: 97_411,
        });
        // Requirement: each row says the finding's level and its severity
        // on the machine, the rating its sources give beside (decision
        // 0162, Q-479). Technique: an urgent finding on a household's
        // machine, an unfixed one there and on the most exposed. Oracle:
        // the step's rules (`atomos_scan::level`).
        let household = Weighing {
            exposure: atomos_catalogue::Severity::Low,
            tier: atomos_config::risk::Tier::Micro,
        };
        assert_eq!(
            row(&fixable, household),
            [
                "warning",
                "high",
                "high",
                "CVE-2024-6387",
                "openssh",
                "2026-11-02",
                "43.2%",
                "1:9.7p1-7"
            ]
        );
        let unfixed = row(&found(Status::Unfixed, None), household);
        assert_eq!(unfixed[..3], ["hint", "medium", "high"]);
        assert_eq!(unfixed[5..], ["no", "-", "not yet"]);
        let exposed = row(&found(Status::Unfixed, None), Weighing::UNKNOWN);
        assert_eq!(exposed[..3], ["warning", "critical", "high"]);
        assert_eq!(
            row(&found(Status::Undetermined, None), household)[7],
            "undetermined"
        );
    }

    #[test]
    fn a_kev_entry_debian_holds_unimportant_is_a_row_of_why_it_is_not_urgent() {
        // Requirement: a KEV entry Debian holds unimportant for its build
        // is still shown, with that reason (the coordinator's ruling of
        // 2026-12-23 on review finding 2). Technique: the entry, and one
        // of another urgency of Debian's. Oracle: the reason written by
        // hand.
        let mut listed = found(Status::Unfixed, None);
        listed.exploited = Some(Exploited {
            added: "2026-11-02".to_owned(),
            due: None,
            ransomware: false,
        });
        listed.debian = Some(Debian {
            urgency: Urgency::Unimportant,
            scope: None,
            no_advisory: None,
        });
        assert!(!listed.urgent());
        assert_eq!(
            excepted(&listed),
            Some([
                "CVE-2024-6387".to_owned(),
                "listed in CISA's catalogue since 2026-11-02, and not urgent: Debian holds it \
                 unimportant for its build"
                    .to_owned()
            ])
        );
        listed.debian = Some(Debian {
            urgency: Urgency::High,
            scope: None,
            no_advisory: None,
        });
        assert!(listed.urgent());
        assert_eq!(excepted(&listed), None, "urgent: no row of why not");
    }

    #[test]
    fn an_advisory_of_maintenance_is_a_row_of_its_kind_its_crate_and_a_mirror_s_rating() {
        let mut unfixed = found(Status::Unfixed, None);
        unfixed.id = "CVE-2021-38187".to_owned();
        unfixed.package.name = "anymap".to_owned();
        unfixed.package.version = "0.12.1".to_owned();
        let mut advised = Maintenance::of(unfixed, "unmaintained".to_owned());
        assert_eq!(
            maintained(&advised),
            [
                "unmaintained",
                "CVE-2021-38187",
                "anymap 0.12.1",
                "-",
                "not yet"
            ]
        );
        advised.rating = Some(Rating::Critical);
        advised.fixed = Some("1.0.0".to_owned());
        assert_eq!(maintained(&advised)[3..], ["critical", "1.0.0"]);
    }

    #[test]
    fn a_reproduction_says_whose_feeds_it_took_and_when_they_were_fetched() {
        let kept = |fetched: &str| atomos_scan::feeds::Kept {
            feed: "cisa-kev".to_owned(),
            url: String::new(),
            sha256: String::new(),
            size: 0,
            fetched: fetched.to_owned(),
            modified: None,
            entity_tag: None,
            dated: None,
        };
        let path = std::path::Path::new("gw.scan.json");
        let said = |pinned: &[atomos_scan::feeds::Kept]| {
            let notice = reproduced(path, pinned);
            assert!(notice.is_information());
            notice.text
        };
        assert_eq!(
            said(&[kept("2026-12-13T21:00:48Z"), kept("2026-12-13T21:00:00Z")]),
            "the feeds of gw.scan.json, fetched 2026-12-13T21:00:00Z to 2026-12-13T21:00:48Z: a \
             reproduction of that report, not an assessment of today"
        );
        assert!(said(&[kept("2026-12-13T21:00:00Z")]).contains(", fetched 2026-12-13T21:00:00Z:"));
        assert_eq!(
            said(&[]),
            "the feeds of gw.scan.json: a reproduction of that report, not an assessment of today"
        );
        // Said of a reproduction alone, never of a scan that fetched.
        assert!(reproduction(Some(path), &Taking::Pinned(vec![])).is_some());
        assert!(reproduction(None, &Taking::Live).is_none());
    }

    #[test]
    fn the_feeds_are_taken_as_the_flags_say() {
        assert_eq!(taking(None).expect("live"), Taking::Live);
        let directory = tempfile::tempdir().expect("a directory");
        let report = directory.path().join("report.json");
        let written = serde_json::json!({"result": {"feeds": []}, "findings": []});
        std::fs::write(&report, written.to_string()).expect("written");
        assert_eq!(
            taking(Some(&report)).expect("pinned"),
            Taking::Pinned(Vec::new())
        );
        let missing = taking(Some(&directory.path().join("none.json"))).expect_err("none");
        assert!(
            atomos_error::said(missing.as_ref()).starts_with("reading the report"),
            "{}",
            atomos_error::said(missing.as_ref())
        );
        std::fs::write(&report, b"[]").expect("written");
        let unread = taking(Some(&report)).expect_err("no report");
        assert!(
            atomos_error::said(unread.as_ref()).contains("it is no report of `atomos scan --json`"),
            "{}",
            atomos_error::said(unread.as_ref())
        );
        assert_eq!(verb(&Taking::Live), "Fetch");
        // Only today's feeds over every image whole say that nothing
        // raises an acknowledged finding.
        assert!(whole(&Taking::Live, Verdict::Holds));
        assert!(!whole(&Taking::Live, Verdict::Incomplete));
        assert!(!whole(&Taking::Pinned(Vec::new()), Verdict::Holds));
        assert_eq!(verb(&Taking::Pinned(Vec::new())), "Take");
        assert_eq!(plural(1, "year"), "year");
        assert_eq!(plural(0, "year"), "years");
    }

    #[test]
    fn a_kept_report_keeps_its_feeds_whatever_the_fetches_after_it_take() {
        use atomos_cache::collection::Policy;
        use atomos_cache::roots::{Anchor, Registration};
        use atomos_cache::usage::Reference;
        let directory = tempfile::tempdir().expect("a cache");
        let root = directory.path();
        let report = root.join("scan.json");
        std::fs::write(&report, b"{\"result\":{\"feeds\":[]}}").expect("a report");
        assert_eq!(anchored(Some(&report)), Anchor::File(report.clone()));
        assert_eq!(anchored(None), Anchor::Named("scan".to_owned()));
        // Two feeds, as two fetches took them a day apart.
        let store = atomos_cache::Store::open(root.join("scan")).expect("a store");
        let (then, now) = ("aa".repeat(32), "bb".repeat(32));
        let long_ago = std::time::SystemTime::now() - std::time::Duration::from_hours(48);
        for key in [&then, &now] {
            store.put(key, b"a feed").expect("kept");
            std::fs::File::options()
                .write(true)
                .open(root.join("scan").join(&key[..2]).join(&key[2..]))
                .and_then(|file| file.set_modified(long_ago))
                .expect("aged");
        }
        let one = |key: &str| [Reference::new("scan", key)].into_iter().collect();
        // The report reproduced, then a fetch, then another.
        let register = |anchor: &Anchor, key: &str| {
            crate::cache::registered(root, anchor, &one(key), Registration::Replacing)
                .expect("registered");
        };
        register(&anchored(Some(&report)), &then);
        register(&anchored(None), &now);
        register(&anchored(None), &now);
        atomos_cache::places::domain(root)
            .collect(&Policy::reached(None))
            .expect("collected");
        assert!(store.get(&then).expect("asked").is_some(), "the report's");
        assert!(
            store.get(&now).expect("asked").is_some(),
            "the last fetch's"
        );
        // The report gone, its feeds go with it.
        std::fs::remove_file(&report).expect("gone");
        std::fs::File::options()
            .write(true)
            .open(root.join("scan").join(&then[..2]).join(&then[2..]))
            .and_then(|file| file.set_modified(long_ago))
            .expect("aged");
        atomos_cache::places::domain(root)
            .collect(&Policy::reached(None))
            .expect("collected");
        assert!(store.get(&then).expect("asked").is_none());
    }

    /// Verifies: REQ-SCAN-148. The table says a browser behind in the
    /// finding's own words: no milestones where it lacks none, one, or
    /// several, "at least" where the listing begins after it; and a browser
    /// current as current. Technique: partition by milestones lacked, none,
    /// one and several, and by behind or not. Oracle: specification, the
    /// rows written by hand.
    #[test]
    fn a_browser_s_row_says_its_distance_as_its_finding_does() {
        use atomos_scan::browser::{Behind, Dated, Lag};
        use atomos_scan::level::Level;

        let dated = |version: &str, milestone: u64, day: &str| Dated {
            version: version.to_owned(),
            milestone,
            day: day.to_owned(),
        };
        let lag = |milestones: u64, at_least: bool, days: i64| Lag {
            browser: "Chromium".to_owned(),
            package: "chromium 159.0.8154.107-1~deb13u1".to_owned(),
            version: "159.0.8154.107".to_owned(),
            channel: "Google's Stable for Linux".to_owned(),
            newest: dated("159.0.8154.112", 159, "2026-12-17"),
            of: "2026-12-28".to_owned(),
            behind: Some(Behind {
                since: dated("159.0.8154.112", 159, "2026-12-17"),
                days,
                at_least,
                releases: 1,
                milestones,
                due: "2026-12-24".to_owned(),
                urgent: Vec::new(),
                level: Level::Warning,
            }),
        };
        let behind = |row: &str| {
            format!(
                "warning on 2026-12-28: {row} behind Google's Stable for Linux 159.0.8154.112 of \
                 2026-12-17, since 159.0.8154.112 of 2026-12-17"
            )
        };
        for (lag, said) in [
            (lag(0, false, 11), behind("11 days")),
            (lag(1, false, 1), behind("1 milestone and 1 day")),
            (
                lag(3, true, 49),
                behind("3 milestones and at least 49 days"),
            ),
            (
                Lag {
                    behind: None,
                    ..lag(0, false, 0)
                },
                "current on 2026-12-28: Google's Stable for Linux 159.0.8154.112 of 2026-12-17"
                    .to_owned(),
            ),
        ] {
            assert_eq!(browsed(&lag), ["Chromium 159.0.8154.107".to_owned(), said]);
        }
    }
}
