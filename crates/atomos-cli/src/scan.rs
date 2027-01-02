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

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_cache::collection::Policy;
use atomos_cache::lease::Lease;
use atomos_cache::roots::{Anchor, Registration};
use atomos_cache::usage::Usage;
use atomos_config::warnings::{self, Said, Warning};
use atomos_error::{Context as _, Error};
use atomos_gettext::Message;
use atomos_output::{Output, Summary};
use atomos_quantity_notation::{NOT_KNOWN, Notation, Share};
use atomos_scan::browser::Lag;
use atomos_scan::confined::Reader;
use atomos_scan::feeds::{Addresses, Kept};
use atomos_scan::fetch::{Keeper, Taken, Taking};
use atomos_scan::finding::{Affected, Maintenance, Rating, Status, Vulnerability};
use atomos_scan::level::{self, Weighing};
use atomos_scan::report::{self, Image, Report};
use atomos_scan::scanning::{self, Scanned};
use atomos_scan::supplied::{self, Found};
use atomos_scan::verdict::{self, Verdict};
use atomos_scan::{principles, step};
use atomos_security_documents::attachment;
use atomos_security_documents::evidence::{Digest, Writer};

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
    // The feeds' reader is this program, started again at its own path
    // (`atomos_scan::confined`): the one binary of the command line.
    let program = std::env::current_exe().context("finding this program, the feeds' reader")?;
    let keeper = Keeper::open(
        &root.join(atomos_cache::places::SCAN),
        &usage,
        atomos_https::Client::new(
            atomos_http_agent::policy::SCAN,
            crate::revocation::checked()?,
        ),
        Addresses::default(),
        Reader::at(program),
    )
    .context("opening where the feeds are kept")?;
    let (scanned, report, taken) = scanned(
        (&arguments.bills, machine.as_ref()),
        &keeper,
        &taking,
        output,
    )?;
    crate::cache::registered(&root, &anchor, &usage.used(), Registration::Replacing)?;
    let collected = atomos_cache::places::domain(&root).collect(&Policy::reached(cap));
    let weighing = machine
        .as_ref()
        .map_or(Weighing::UNKNOWN, |machine| Weighing::of(&machine.config));
    // What the severity column weighs on: the machine named, or the most
    // exposed of the largest project where none is (Q-479).
    let on = machine.as_ref().map_or_else(
        || "the most exposed".to_owned(),
        |machine| machine.config.name.value.to_string(),
    );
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
        Some(Machine { config, .. }) => {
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
            output.summary(&table(image, weighing, &on));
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

/// A machine `--machine` names.
struct Machine {
    /// How it is named.
    display: String,
    /// Its configuration, read and checked as a build reads it.
    config: atomos_config::schema::Config,
    /// Its file: what the documents attached to its copies are relative to.
    file: PathBuf,
}

/// The machine `--machine` names of the project, read and checked as a
/// build reads it, and how it is named: none where none is named.
///
/// # Errors
///
/// A machine named for more than one image, a name that is no machine's of
/// the project, or a project or machine's file that does not read.
fn machine(arguments: &ScanArguments, output: &Output) -> Result<Option<Machine>, Error> {
    let Some(name) = &arguments.machine else {
        return Ok(None);
    };
    let bills = arguments.bills.len();
    if bills != 1 {
        return Err(Error::message(format!(
            "a machine is named for one image, and {bills} bills of materials are given: name \
         one machine and its image's bill"
        )));
    }
    let places = crate::reading::places(arguments.project.as_deref())?;
    let place = crate::reading::chosen(places, std::slice::from_ref(name))?
        .into_iter()
        .next()
        .context("a project names each machine once")?;
    let route = output.route(format!("Read {}", place.file().display()));
    let reading = Reading::on(&route);
    let (display, read) = crate::reading::checked(&place, &route, &reading)?;
    Ok(Some(Machine {
        display,
        config: read.config.into_config(),
        file: place.file().to_path_buf(),
    }))
}

/// The digests of the bills of materials the record of the build beside
/// the bill at `path` names as that build wrote them -- the record of the
/// same name, `gw.manifest.json` beside `gw.cdx.json` -- and none where no
/// record is there or it names none: what a bill is read as atomos's by
/// (roadmap M4.105).
fn written_beside(path: &Path) -> BTreeSet<Digest> {
    /// The most of a build's record read: some megabytes, for an image of
    /// thousands of packages.
    const RECORD: usize = 64 << 20;
    let Some(named) = crate::placing::Named::of_the_bill(path) else {
        return BTreeSet::new();
    };
    atomos_config::inputs::read_at_most(&named.record(), RECORD)
        .ok()
        .and_then(|text| atomos_engine::manifest::bills_written(&text).ok())
        .unwrap_or_default()
        .iter()
        .filter_map(|written| written.parse().ok())
        .collect()
}

/// Each document a copy of `copies` refers to, as found where `machine`'s
/// configuration names the documents attached to its copies -- relative to
/// its file, as `files.from` is -- by the SHA-256 the bill names it by: read
/// by its one reader where a file of those bytes is named, and else unread,
/// with why (decision 0281, R3 and R7; roadmap M4.105).
fn documents(copies: &[supplied::Subject], machine: Option<&Machine>) -> BTreeMap<Digest, Found> {
    let wanted: BTreeSet<Digest> = copies
        .iter()
        .flat_map(|copy| &copy.documents)
        .map(|document| document.sha256)
        .collect();
    let Some(machine) = machine else {
        return wanted
            .into_iter()
            .map(|digest| {
                (
                    digest,
                    Found::Unread(
                        "no machine is named, whose configuration names its documents: name the \
                         image's machine with --machine"
                            .to_owned(),
                    ),
                )
            })
            .collect();
    };
    let base = machine
        .file
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut found = BTreeMap::new();
    let mut unreadable = Vec::new();
    let named = machine
        .config
        .files
        .iter()
        .flat_map(|file| &file.security_documents);
    for document in named {
        let path = atomos_config::inputs::security_document(base, &document.value);
        let bytes = match atomos_config::inputs::read_at_most(&path, attachment::BYTES) {
            Ok(bytes) => bytes,
            Err(unread) => {
                unreadable.push(format!(
                    "{}: {}",
                    path.display(),
                    atomos_error::said(&unread)
                ));
                continue;
            }
        };
        let digest = Digest::of(&bytes);
        if wanted.contains(&digest) && !found.contains_key(&digest) {
            let read = attachment::read(&bytes).map_or_else(
                |error| {
                    Found::Unread(format!(
                        "{} does not read: {}",
                        path.display(),
                        atomos_error::said(&error)
                    ))
                },
                Found::Read,
            );
            found.insert(digest, read);
        }
    }
    // A document not found among those that could be read may be one of
    // those that could not: said, not taken for one the file never named.
    if !unreadable.is_empty() {
        for digest in wanted {
            found.entry(digest).or_insert_with(|| {
                Found::Unread(format!(
                    "none of the documents the machine's configuration names that could be \
                     read is of this digest, and these could not be read: {}",
                    unreadable.join("; ")
                ))
            });
        }
    }
    found
}

/// What the scan of `one` says beside its findings: that its bill is read as
/// a third party's, where no record of a build names it; each component a
/// supplier declares that is passed over, of a type atomos inventories
/// itself; and each statement that speaks for no node of its copy
/// (decision 0281, R4).
fn noted(one: &Scanned, output: &Output) {
    if one.bill.origin.writer == Writer::ThirdParty {
        output.note(&format!(
            "{} is read as a third party's bill: no record of a build beside it names its \
             digest, so what it says in atomos's namespace is passed over and no document of a \
             copy's is read from it",
            one.named
        ));
    }
    for passed in &one.supplied.passed_over {
        output.note(&format!(
            "{}: the supplier's document {} of {} names the Debian package {}, passed over: \
             atomos inventories Debian's packages itself, from the image",
            one.named, passed.document, passed.subject, passed.named
        ));
    }
    for unscoped in &one.supplied.unscoped {
        output.note(&format!(
            "{}: the supplier's document {} of {} states {}, which is no node of the copy: \
             kept out",
            one.named, unscoped.document, unscoped.subject, unscoped.named
        ));
    }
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
fn withheld(machine: Option<&Machine>, stepped: &[Said], output: &Output) {
    if let Some(Machine {
        display, config, ..
    }) = machine
    {
        // Withheld: a stop is among them, so the build's own words hold it.
        let stops = warnings::held(display, config, stepped)
            .err()
            .map_or_default(|error| error.diagnostics());
        for stop in stops {
            output.diagnostic(stop.entry, &stop.rendered(&|_: &str| None));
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

/// The bills `bills` read -- each with what the suppliers of its copies
/// declare and state, read where `machine`'s configuration names their
/// documents -- the report of their scan, the feeds taken from `keeper` as
/// `taking` says, each step on the route; and every feed as it was taken.
fn scanned(
    (bills, machine): (&[PathBuf], Option<&Machine>),
    keeper: &Keeper,
    taking: &Taking,
    output: &Output,
) -> Result<(Vec<Scanned>, Report, Vec<Taken>), Error> {
    let verb = verb(taking);
    let route = output.route(match bills {
        [bill] => format!("Scan {}", bill.display()),
        _ => format!("Scan {} bills of materials", bills.len()),
    });
    // The bills read first, a step taken before the command knows the rest:
    // whether an image holds a browser, and so whether its releases are
    // fetched, is theirs to say. Every other step is put on the route
    // before the first of them begins, as every route is said: its title,
    // how many steps, and each in its place.
    let scanned = route.step(
        BILLS.english_counted(bills.len() as u64),
        || -> Result<Vec<Scanned>, Error> {
            bills
                .iter()
                .map(|path| {
                    let text = std::fs::read(path)
                        .with_context(|| format!("reading {}", path.display()))?;
                    let one =
                        Scanned::read(&path.display().to_string(), &text, &written_beside(path))?;
                    let found = documents(&one.copies(), machine);
                    Ok(one.supplied(&found))
                })
                .collect()
        },
    )?;
    let fetching = route.add(format!(
        "{verb} Debian's tracker, OSV, CISA's KEV and FIRST's EPSS"
    ));
    let matching = route.add("Match the packages");
    let assessing = route.add(format!(
        "{verb} NVD's assessments of the years the findings are of"
    ));
    // What an image's browser is held to, where an image holds one.
    let browsing = scanning::holds_a_browser(&scanned)
        .then(|| route.add(format!("{verb} Google's releases of Chromium")));
    route.plan();
    for one in &scanned {
        noted(one, output);
    }
    let feeds = route.run(fetching, || {
        keeper.feeds(
            &scanning::ecosystem(&scanned),
            &scanning::packages(&scanned),
            &scanning::crates(&scanned),
            &scanning::modules(&scanned),
            taking,
        )
    })?;
    let found = route.run(matching, || -> Result<_, Error> {
        Ok(scanning::matched(&scanned, &feeds))
    })?;
    let (wanted, years) = scanning::wanted(&found);
    let (assessments, assessing) =
        route.run(assessing, || keeper.assessments(&wanted, &years, taking))?;
    let releases = browsing
        .map(|browsing| route.run(browsing, || keeper.releases(taking)))
        .transpose()?;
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

/// The step that reads the bills of materials a scan is given.
const BILLS: Message = Message::counted("Read the bill of materials", "Read %s bills of materials");

/// A count of the source packages assessed.
const SOURCE_PACKAGES: Message = Message::counted("%s source package", "%s source packages");

/// A count of the crates assessed.
const CRATES: Message = Message::counted("%s crate", "%s crates");

/// A count of a package's findings.
const FINDINGS: Message = Message::counted("%s finding", "%s findings");

/// What a scan found of `image`, as a table: the image, its counts, every
/// finding most severe first -- each at its level and of its severity on
/// the machine `weighing` weighs, the rating its sources give it beside --
/// the packages they are of, the advisories of its crates that are no
/// vulnerability, what its copies' suppliers say, and what could not be
/// assessed. The version that fixes a
/// finding is last, where a long one has the room the rest leave.
fn table(image: &Image, weighing: Weighing, on: &str) -> Summary {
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
            "{}, {}",
            SOURCE_PACKAGES.english_counted(assessed.source_packages as u64),
            CRATES.english_counted(assessed.crates as u64)
        ),
    ]);
    let counts = image.counts;
    summary.row([
        "Found, by rating".to_owned(),
        format!(
            "{} critical, {} high, {} medium, {} low, {} negligible, {} {}",
            counts.critical,
            counts.high,
            counts.medium,
            counts.low,
            counts.negligible,
            counts.unknown,
            Rating::Unknown
        ),
    ]);
    if !image.vulnerabilities.is_empty() {
        summary.section("Vulnerabilities");
        let severity = format!("Severity on {on}");
        let mut table = summary.table([
            "Level",
            severity.as_str(),
            "Rating",
            "Vulnerability",
            "Package",
            "Exploited",
            "EPSS",
            "Fixed in",
        ]);
        for vulnerability in &image.vulnerabilities {
            table.row(row(vulnerability, weighing));
        }
        summary.section("Packages");
        let mut table = summary.table(["Package", "Version", "Findings"]);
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
            table.row([
                package.name.clone(),
                version,
                format!(
                    "{}{}",
                    FINDINGS.english_counted(found as u64),
                    held_by(package)
                ),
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
        let mut table =
            summary.table(["Kind", "Advisory", "Package", "GitHub's rating", "Fixed in"]);
        for advised in &image.maintenance {
            table.row(maintained(advised));
        }
    }
    if !image.browsers.is_empty() {
        summary.section("Browsers: behind their makers' newest release");
        for lag in &image.browsers {
            summary.row(browsed(lag));
        }
    }
    supplied_sections(&mut summary, image);
    if !image.unassessed.is_empty() {
        summary.section("Not assessed");
        for unassessed in &image.unassessed {
            summary.row([unassessed.component.as_str(), unassessed.why.as_str()]);
        }
    }
    summary
}

/// Which of the image's packages hold `package`, as its row says it: built
/// from it or carrying it, as atomos measured -- nothing where the bill
/// names none, a crate of no program's -- and, apart, which copies'
/// suppliers declare it, each copy by its place (decision 0281, R1).
fn held_by(package: &Affected) -> String {
    let held: Vec<&str> = package
        .binaries
        .iter()
        .chain(&package.carried_by)
        .map(String::as_str)
        .collect();
    let declared: Vec<&str> = package
        .declared_by
        .iter()
        .map(|by| by.subject.as_str())
        .collect();
    let mut parts = Vec::new();
    if !held.is_empty() {
        parts.push(format!("held by {}", held.join(", ")));
    }
    if !declared.is_empty() {
        parts.push(format!(
            "declared by the supplier of {}",
            declared.join(", ")
        ));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(", {}", parts.join(", "))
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
        vulnerability.rating.to_string(),
        vulnerability.id.clone(),
        vulnerability.package.name.clone(),
        vulnerability
            .exploited
            .as_ref()
            .map_or_else(|| "no".to_owned(), |exploited| exploited.added.clone()),
        vulnerability.epss.map_or_else(
            || NOT_KNOWN.to_owned(),
            // FIRST's probability in hundred-thousandths, a share to a
            // tenth of a percent.
            |likelihood| {
                Share::tenths(f64::from(likelihood.probability) / 1000.0)
                    .written(&Notation::ENGLISH)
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

/// What the suppliers of `image`'s copies say, as sections of its table
/// `summary`: each statement beside the finding it speaks of, and each
/// document that holds part of the image from every feed (decision 0281,
/// R4, R5 and R7).
fn supplied_sections(summary: &mut Summary, image: &Image) {
    let stated: Vec<[String; 2]> = image
        .vulnerabilities
        .iter()
        .flat_map(|vulnerability| {
            vulnerability
                .statements
                .iter()
                .map(move |one| stated_row(vulnerability, one))
        })
        .collect();
    if !stated.is_empty() {
        summary.section("What suppliers state, beside the findings: lowering none");
        for row in stated {
            summary.row(row);
        }
    }
    if !image.supplied.is_empty() {
        summary.section("Held by a supplier's document: not assessed");
        for unheld in &image.supplied {
            summary.row(supplied_row(unheld));
        }
    }
    if !image.analysed.is_empty() {
        summary.section("What the project's own scanners left open");
        for run in &image.analysed {
            summary.row(analysed_row(run));
        }
    }
}

/// A run of a scanner of the project's own, as a row of the table: the
/// tool and its run, the log and the copy it is of, and what it leaves
/// open (decision 0281, R7; roadmap M4.107).
fn analysed_row(run: &atomos_scan::supplied::Analysed) -> [String; 2] {
    [
        format!(
            "{} run {}: {} of {}",
            run.tool(),
            run.run,
            run.document,
            run.subject
        ),
        run.said(),
    ]
}

/// What a supplier states of `vulnerability`, `stated`, as a row of the
/// table: the finding, what the statement says of it, and whose word it is
/// -- the document of the copy, its declared authors, "author unverified",
/// and whether it is bound to the copy's bytes (decision 0281, R4 and R5).
fn stated_row(
    vulnerability: &Vulnerability,
    stated: &atomos_scan::supplied::Stated,
) -> [String; 2] {
    let why = stated
        .justification
        .map(str::to_owned)
        .or_else(|| stated.impact.clone())
        .or_else(|| stated.action.clone())
        .map_or_else(String::new, |why| format!(": {why}"));
    let authors = if stated.authors.is_empty() {
        "no author declared".to_owned()
    } else {
        format!("by {}", stated.authors.join(", "))
    };
    [
        format!(
            "{} {} {}",
            vulnerability.id, vulnerability.package.name, vulnerability.package.version
        ),
        format!(
            "{} says {}{why} -- {} of {}, {authors}, {}, {}",
            stated.vulnerability,
            stated.status,
            stated.document,
            stated.subject,
            stated.authorship,
            stated.integrity
        ),
    ]
}

/// A supplier's document that holds part of the image from every feed, as a
/// row of the table: the document of its copy, and what it leaves
/// unassessed or why it was not read (decision 0281, R7).
fn supplied_row(unheld: &atomos_scan::supplied::Unheld) -> [String; 2] {
    let what = unheld.unread.as_ref().map_or_else(
        || {
            unheld
                .components
                .iter()
                .map(|one| format!("{}: {}", one.component, one.why))
                .collect::<Vec<_>>()
                .join("; ")
        },
        |why| format!("unread: {why}"),
    );
    [format!("{} of {}", unheld.document, unheld.subject), what]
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
            .map_or_else(|| "-".to_owned(), |rating| rating.to_string()),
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
    let mut summary = Summary::new("Feeds");
    let mut table = summary.table(["Feed", "Fetched", "Of", "SHA-256"]);
    for kept in &report.feeds {
        table.row([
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

    use super::analysed_row;
    use super::{
        BILLS, Machine, anchored, browsed, documents, excepted, held_by, maintained, reproduced,
        reproduction, row, stated_row, supplied_row, taking, verb, whole,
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
                declared_by: std::collections::BTreeSet::new(),
                fork: None,
            },
            status,
            fixed: fixed.map(str::to_owned),
            rating: Rating::High,
            cvss: None,
            nvd: None,
            exploited: None,
            epss: None,
            debian: None,
            advisory: None,
            description: String::new(),
            sources: BTreeSet::new(),
            statements: Vec::new(),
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
        // A crate measured in a program and declared by a copy's supplier:
        // both origins, apart.
        let by = |subject: &str| atomos_scan::matching::Declaration {
            subject: subject.to_owned(),
            document: "06".repeat(32),
        };
        package.carried_by = BTreeSet::from(["a-program".to_owned()]);
        package.declared_by = BTreeSet::from([by("/opt/shop")]);
        assert_eq!(
            held_by(&package),
            ", held by a-program, declared by the supplier of /opt/shop"
        );
        package.carried_by.clear();
        package.declared_by.insert(by("/srv/site"));
        assert_eq!(
            held_by(&package),
            ", declared by the supplier of /opt/shop, /srv/site"
        );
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
        assert_eq!(unfixed[5..], ["no", "\u{2014}", "not yet"]);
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
            assert_eq!(notice.entry.kind, atomos_catalogue::Kind::Information);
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
        let written = atomos_json::json!({"result": {"feeds": []}, "findings": []});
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
        assert_eq!(BILLS.english_counted(1), "Read the bill of materials");
        assert_eq!(BILLS.english_counted(2), "Read 2 bills of materials");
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

    #[test]
    fn a_supplier_s_word_is_said_beside_its_finding_with_whose_it_is() {
        // Requirement: a statement is shown beside its finding, attributed
        // and scoped; a supplier's document that holds part of the image is
        // said with what it leaves unassessed or why it was not read
        // (decision 0281, R4, R5 and R7). Technique: partitions -- a
        // justification, an impact, an action, none; declared authors or
        // none; unread or not. Oracle: the rule's text.
        use atomos_scan::matching::{Reason, Unassessed};
        use atomos_scan::supplied::{Stated, Unheld};
        let finding = found(Status::Fixable, Some("1:9.7p1-7"));
        let stated =
            |justification, impact: Option<&str>, action: Option<&str>, authors: &[&str]| Stated {
                subject: "/usr/local/bin/shop".to_owned(),
                document: "./vendor/shop.vex.json".to_owned(),
                sha256: "ab".repeat(32),
                vulnerability: "CVE-2024-6387".to_owned(),
                status: "not_affected",
                justification,
                impact: impact.map(str::to_owned),
                action: action.map(str::to_owned),
                authors: authors.iter().map(|one| (*one).to_owned()).collect(),
                authorship: "author unverified".to_owned(),
                integrity: "bound",
            };
        let said = |one: &Stated| stated_row(&finding, one)[1].clone();
        assert_eq!(
            stated_row(&finding, &stated(None, None, None, &[]))[0],
            "CVE-2024-6387 openssh 1:9.2p1-2"
        );
        assert_eq!(
            [
                said(&stated(
                    Some("vulnerable_code_not_in_execute_path"),
                    None,
                    None,
                    &["Supplier"]
                )),
                said(&stated(None, Some("never called"), None, &["A", "B"])),
                said(&stated(None, None, Some("update"), &[])),
                said(&stated(None, None, None, &[])),
            ],
            [
                "CVE-2024-6387 says not_affected: vulnerable_code_not_in_execute_path -- \
                 ./vendor/shop.vex.json of /usr/local/bin/shop, by Supplier, author unverified, \
                 bound",
                "CVE-2024-6387 says not_affected: never called -- ./vendor/shop.vex.json of \
                 /usr/local/bin/shop, by A, B, author unverified, bound",
                "CVE-2024-6387 says not_affected: update -- ./vendor/shop.vex.json of \
                 /usr/local/bin/shop, no author declared, author unverified, bound",
                "CVE-2024-6387 says not_affected -- ./vendor/shop.vex.json of \
                 /usr/local/bin/shop, no author declared, author unverified, bound",
            ]
        );
        let unheld = |unread: Option<&str>, components: &[&str]| Unheld {
            subject: "/usr/local/bin/shop".to_owned(),
            document: "./vendor/shop.cdx.json".to_owned(),
            sha256: "ab".repeat(32),
            unread: unread.map(str::to_owned),
            components: components
                .iter()
                .map(|one| Unassessed {
                    component: (*one).to_owned(),
                    reason: Reason::NoFeed,
                    why: "no feed".to_owned(),
                })
                .collect(),
        };
        assert_eq!(
            [
                supplied_row(&unheld(Some("it does not read"), &[])),
                supplied_row(&unheld(None, &["a", "b"])),
            ],
            [
                [
                    "./vendor/shop.cdx.json of /usr/local/bin/shop".to_owned(),
                    "unread: it does not read".to_owned()
                ],
                [
                    "./vendor/shop.cdx.json of /usr/local/bin/shop".to_owned(),
                    "a: no feed; b: no feed".to_owned()
                ],
            ]
        );
    }

    /// Verifies: REQ-SCAN-78. Technique: partition. Oracle: specification.
    #[test]
    fn a_project_scanner_s_run_is_shown_with_what_it_leaves_open() {
        // What decides it: REQ-SCAN-78 -- one finding per run and subject, its count and its
        // rules -- shown as the step says it: the tool and its run, the log and its copy.
        use atomos_scan::supplied::{Analysed, Ruled};
        let run = Analysed {
            subject: "/usr/local/bin/shop".to_owned(),
            document: "reports/shop.sarif".to_owned(),
            sha256: "cd".repeat(32),
            run: 1,
            tool: "CodeQL".to_owned(),
            version: None,
            completed: true,
            open: 2,
            rules: vec![Ruled {
                rule: Some("js/xss".to_owned()),
                open: 2,
            }],
            suppressed: 0,
            bearing: true,
        };
        assert_eq!(
            analysed_row(&run),
            [
                "CodeQL run 1: reports/shop.sarif of /usr/local/bin/shop".to_owned(),
                "2 results open: js/xss (2)".to_owned()
            ]
        );
    }

    #[test]
    fn a_document_is_found_by_its_digest_where_the_machine_s_file_names_it() {
        // Requirement: the step reads a document the image's bill refers
        // to where the machine's file names it, by its digest; one it
        // cannot find is said unread, with every named document that could
        // not be read -- never as one the file does not name; without a
        // machine none is found; a bill of another ending, or with no record
        // beside it, is held to no record (roadmap M4.105). Technique:
        // partitions -- found, not among those read beside one that is no
        // file, one of the digest that does not read, one named the bill
        // does not refer to, no machine; a bill's ending. Oracle: the rule's
        // text.
        use atomos_scan::supplied::{Found, Referred, Subject};
        use atomos_security_documents::evidence::Digest;
        let at = tempfile::tempdir().expect("a directory");
        let bill = br#"{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": "shop"}}}"#;
        std::fs::create_dir_all(at.path().join("vendor/gone.cdx.json")).expect("a directory");
        std::fs::write(at.path().join("vendor/shop.cdx.json"), bill).expect("the bill");
        // Named, and of a digest the bill refers to, but no document; named,
        // and of a digest it does not refer to.
        let junk = b"no document".as_slice();
        std::fs::write(at.path().join("vendor/junk.json"), junk).expect("junk");
        std::fs::write(at.path().join("vendor/other.json"), b"{}").expect("another");
        let config = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "files:\n  - from: ./shop\n    to: /usr/local/bin/shop\n    security_documents:\n      \
             - ./vendor/shop.cdx.json\n      - ./vendor/gone.cdx.json\n      \
             - ./vendor/junk.json\n      - ./vendor/other.json\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let machine = Machine {
            display: "gw".to_owned(),
            config,
            file: at.path().join("gw.atomos.yaml"),
        };
        let (read, missing) = (Digest::of(bill), Digest::of(b"another document"));
        let copies = [Subject {
            place: "/usr/local/bin/shop".to_owned(),
            digests: BTreeSet::new(),
            documents: [read, missing, Digest::of(junk)]
                .map(|sha256| Referred {
                    url: "vendor/shop.cdx.json".to_owned(),
                    sha256,
                })
                .into(),
        }];
        let found = documents(&copies, Some(&machine));
        assert!(
            matches!(found.get(&read), Some(Found::Read(_))),
            "{found:?}"
        );
        assert!(
            matches!(found.get(&missing), Some(Found::Unread(why))
                if why.starts_with("none of the documents the machine's configuration names")
                    && why.ends_with("gone.cdx.json: no regular file")),
            "{found:?}"
        );
        assert!(
            matches!(found.get(&Digest::of(junk)), Some(Found::Unread(why))
                if why.contains("junk.json does not read: it is no document of a format")),
            "{found:?}"
        );
        assert_eq!(found.len(), 3, "only what the bill refers to: {found:?}");
        // A bill of another ending names no build's record beside it.
        assert!(super::written_beside(std::path::Path::new("gw.json")).is_empty());
        assert!(super::written_beside(&at.path().join("gw.cdx.json")).is_empty());
        assert!(
            documents(&copies, None).values().all(|one| matches!(one,
                Found::Unread(why) if why.starts_with("no machine is named"))),
            "without a machine"
        );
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
