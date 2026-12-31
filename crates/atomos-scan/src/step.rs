// SPDX-License-Identifier: Apache-2.0

//! The software-advisory step's findings: what a scan found of a finished
//! image, raised as entries of the one catalogue at Q-479's levels
//! ([decision 0162](../../../docs/decisions/0162-one-software-advisory-step.md),
//! roadmap M4.82; [decision 0154](../../../docs/decisions/0154-one-taxonomy-of-findings.md)).
//!
//! - An urgent vulnerability ([`Vulnerability::urgent`]) is
//!   `known-vulnerability`, held until the machine's file acknowledges it:
//!   one for each such vulnerability of each package, named by both and the
//!   version held as its subject -- "KEV-with-fix first" (the owner's fleet
//!   part 4).
//! - The other vulnerabilities levelled a warning ([`crate::level`]) of one
//!   package at one version are one finding, `vulnerable-package`, its
//!   subject the package and the version: one finding for one root cause,
//!   the package not mended (Q-617), never a flood of one each -- the
//!   report lists every one.
//! - Each held vulnerability finding is raised for the facts an
//!   acknowledgement answers -- of each vulnerability the version held,
//!   what mends it, whether it is urgent -- so that the acknowledgement
//!   lapses the day a version mends what had no mend, a new vulnerability
//!   is weighed a warning, or the image holds another version. Its severity
//!   is the risk analysis's on the machine, and the source's rating is said
//!   beside it.
//! - One levelled an error -- malicious code -- is `malicious-component`,
//!   which no acknowledgement passes.
//! - Those levelled hints are said once for the image,
//!   `vulnerabilities-of-little-weight`; each is in the report.
//! - An advisory of maintenance -- a component unmaintained, a notice -- is
//!   a hint, `component-unmaintained`.
//! - A package of a hand list ([`crate::principles`]) is
//!   `software-against-principles`, held until acknowledged, its subject the
//!   package -- once, whatever version.
//! - A browser behind its maker's newest release ([`crate::browser`]) at
//!   the level its lag says: a warning, `browser-behind`, held until
//!   acknowledged, its subject the browser's package and the version held,
//!   its facts that version, the maker's newest and the urgent
//!   vulnerabilities that make a release due at once -- so that its
//!   acknowledgement lapses with the maker's next release; a hint,
//!   `browser-release-pending`, where the intake still holds every release
//!   it lacks by its week.
//!
//! An acknowledgement is written in the machine's file and changes nothing
//! of the image: the step alone runs again
//! (`atomos_config::warnings::said_of_the_image`).

use atomos_catalogue::{Entry, Severity};
use atomos_config::warnings::{self, Warning};

use crate::browser::{self, Lag};
use crate::finding::{Maintenance, Rating, Status, Vulnerability};
use crate::level::{self, Level, Weighing};
use crate::principles::Held;
use crate::report::Image;
use crate::supplied::{Analysed, Unheld};

/// Every finding the step raises of `image` on the machine `weighing`
/// weighs, `held` the packages of it a hand list names
/// ([`crate::principles::held`]): the errors and the urgent warnings each,
/// in the report's order, then one warning for each package the other
/// warnings are of, then the hand list's, then each browser behind its
/// maker -- its warning, or its hint -- then the hints of the
/// vulnerabilities, then one warning for each document of a copy's
/// supplier that holds part of the image from every feed.
#[must_use]
pub fn raised(image: &Image, weighing: Weighing, held: &[Held]) -> Vec<Warning> {
    let name = named(image);
    let mut raised = Vec::new();
    let mut packages: Vec<Package<'_>> = Vec::new();
    let mut little = 0_usize;
    for vulnerability in &image.vulnerabilities {
        let levelled = level::levelled(vulnerability, weighing);
        match levelled.level {
            Level::Error => raised.push(malicious(name, vulnerability)),
            Level::Warning if vulnerability.urgent() => raised.push(
                Warning::held(
                    &warnings::KNOWN_VULNERABILITY,
                    facts(vulnerability),
                    said(name, vulnerability),
                )
                .of(subject(vulnerability))
                .weighed(weighed(&warnings::KNOWN_VULNERABILITY, weighing)),
            ),
            Level::Warning => {
                let index = packages
                    .iter()
                    .position(|package| package.holds(vulnerability))
                    .unwrap_or(packages.len());
                if index == packages.len() {
                    packages.push(Package {
                        vulnerabilities: Vec::new(),
                        severity: levelled.severity,
                    });
                }
                packages[index].vulnerabilities.push(vulnerability);
                packages[index].severity = packages[index].severity.max(levelled.severity);
            }
            Level::Hint => little += 1,
        }
    }
    raised.extend(packages.iter().map(|package| package.warning(name)));
    raised.extend(held.iter().map(|held| against(name, held, weighing)));
    raised.extend(
        image
            .browsers
            .iter()
            .filter_map(|lag| behind(name, lag, weighing)),
    );
    if little > 0 {
        let (vulnerabilities, weigh) = if little == 1 {
            ("1 vulnerability", "weighs")
        } else {
            (&*format!("{little} vulnerabilities"), "weigh")
        };
        raised.push(Warning::new(
            &warnings::VULNERABILITIES_OF_LITTLE_WEIGHT,
            format!(
                "{name}: {vulnerabilities} {weigh} little on this machine -- each mended by no \
                 released version and weighed below high by the risk analysis, or held \
                 unimportant by its distribution for its build: the report lists every one"
            ),
        ));
    }
    raised.extend(
        image
            .maintenance
            .iter()
            .map(|advised| unmaintained(name, advised)),
    );
    raised.extend(
        image
            .supplied
            .iter()
            .map(|unheld| unassessed_by_its_supplier(name, unheld, weighing)),
    );
    raised.extend(
        image
            .analysed
            .iter()
            .filter(|run| run.open > 0 || !run.completed)
            .map(|run| scanned_by_the_project(name, run, weighing)),
    );
    raised
}

/// The finding of `run`, a run of a scanner of the project's own on a copy
/// of the image `name` that leaves results open or did not end: held where
/// they bear on security or correctness, or may, or the run did not end;
/// information where they bear on neither (decision 0154; roadmap M4.107).
fn scanned_by_the_project(name: &str, run: &Analysed, weighing: Weighing) -> Warning {
    let text = format!(
        "{name}: {}'s run {} of {}, in {}: {}",
        run.tool(),
        run.run,
        run.subject,
        run.document,
        run.said()
    );
    if run.bearing || !run.completed {
        let facts = std::iter::once(run.sha256.clone())
            .chain(
                run.rules
                    .iter()
                    .map(|one| format!("{} {}", one.rule.as_deref().unwrap_or("-"), one.open)),
            )
            .chain((!run.completed).then(|| "unended".to_owned()))
            .collect::<Vec<_>>()
            .join("\n");
        Warning::held(&warnings::SCANNER_RESULTS_OPEN, facts, text)
            .of(run.subject())
            .weighed(weighed(&warnings::SCANNER_RESULTS_OPEN, weighing))
    } else {
        Warning::new(&warnings::SCANNER_RESULTS_NOTED, text)
    }
}

/// The severity of a finding of `entry` on the machine `weighing` weighs:
/// its entry's own impact raised by the machine's exposure, against its
/// project's scale -- what `atomos_config::risk::judged` gives every held
/// finding of a configuration, by the same matrix. A held entry has an
/// impact; one without would weigh as the most.
fn weighed(entry: &Entry, weighing: Weighing) -> Severity {
    weighing.weighed(entry.impact.unwrap_or(Severity::Critical))
}

/// The vulnerabilities levelled a warning, not urgent, of one package at
/// one version: one finding, `vulnerable-package`.
struct Package<'report> {
    /// Each, in the report's order: the most severe first.
    vulnerabilities: Vec<&'report Vulnerability>,
    /// The greatest severity of them on the machine.
    severity: Severity,
}

impl Package<'_> {
    /// Whether `vulnerability` is of this package at this version.
    fn holds(&self, vulnerability: &Vulnerability) -> bool {
        let held = &self.vulnerabilities[0].package;
        let other = &vulnerability.package;
        (&held.ecosystem, &held.name, &held.version)
            == (&other.ecosystem, &other.name, &other.version)
    }

    /// Its warning, of the image `name`: its subject the package and the
    /// version held, its facts each vulnerability's, by identifier.
    fn warning(&self, name: &str) -> Warning {
        let first = self.vulnerabilities[0];
        let mut facts: Vec<String> = self.vulnerabilities.iter().map(|one| facts(one)).collect();
        facts.sort();
        let text = match self.vulnerabilities.len() {
            1 => said(name, first),
            count => {
                let mended = self
                    .vulnerabilities
                    .iter()
                    .filter(|one| one.status == Status::Fixable)
                    .count();
                format!(
                    "{name}: {} holds {count} known vulnerabilities this machine holds back, \
                     {mended} of them mended by a released version -- the most severe {}, {} by \
                     its sources: the report lists every one",
                    package(first),
                    first.id,
                    rated(first.rating)
                )
            }
        };
        Warning::held(&warnings::VULNERABLE_PACKAGE, facts.join("\n\n"), text)
            .of(format!("{} {}", first.package.name, first.package.version))
            .weighed(self.severity)
    }
}

/// The image, as a finding names it: its configuration's name, else its
/// bill's.
fn named(image: &Image) -> &str {
    image
        .image
        .as_ref()
        .map_or(image.bill_of_materials.as_str(), |described| {
            described.name.as_str()
        })
}

/// What tells a finding of `known-vulnerability` from another of the same
/// image: the vulnerability, the package and the version held,
/// `CVE-2024-6387 openssh 1:9.2p1-2` -- an image may hold one package at
/// two versions (two crates of one name, two kernels), each a finding of
/// its own, and each acknowledged on its own.
#[must_use]
pub fn subject(vulnerability: &Vulnerability) -> String {
    let package = &vulnerability.package;
    format!("{} {} {}", vulnerability.id, package.name, package.version)
}

/// What a finding of `vulnerability` is raised for, and an acknowledgement
/// of it answers: the vulnerability, the package and the version held, what
/// mends it and whether it is urgent -- never its wording, its rating or
/// how likely its exploitation is, which change with every feed. Whether it
/// is urgent does change with a feed: a listing in CISA's catalogue, or a
/// CVSS score that reaches 9.0.
fn facts(vulnerability: &Vulnerability) -> String {
    let package = &vulnerability.package;
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}",
        vulnerability.id,
        package.ecosystem,
        package.name,
        package.version,
        vulnerability.status.word(),
        vulnerability.fixed.as_deref().unwrap_or_default(),
        if vulnerability.urgent() {
            "urgent"
        } else {
            "not urgent"
        }
    )
}

/// The package of `vulnerability` at its version, as a finding says it: a
/// crate as a crate, a module of Go's as one -- Go's standard library by
/// its name, a fork linked in a module's place by the fork's path beside
/// the module's.
fn package(vulnerability: &Vulnerability) -> String {
    use atomos_security_documents::osv;
    let package = &vulnerability.package;
    match (&package.upstream, &package.fork) {
        (Some(project), _) => format!("{} ({project} {})", package.name, package.version),
        (None, _) if package.ecosystem == osv::CRATES_IO => {
            format!("the crate {} {}", package.name, package.version)
        }
        (None, Some(fork)) if package.ecosystem == osv::GO => format!(
            "the Go module {}, linked as its fork {fork} {}",
            package.name, package.version
        ),
        (None, None) if package.ecosystem == osv::GO && package.name == crate::golang::STDLIB => {
            format!("Go's standard library {}", package.version)
        }
        (None, None) if package.ecosystem == osv::GO => {
            format!("the Go module {} {}", package.name, package.version)
        }
        (None, _) => format!("{} {}", package.name, package.version),
    }
}

/// What a warning of `vulnerability` says.
fn said(name: &str, vulnerability: &Vulnerability) -> String {
    let mends = match (&vulnerability.fixed, vulnerability.status) {
        (Some(fixed), Status::Fixable) => format!("{fixed} mends it"),
        (_, Status::Undetermined) => "its publisher has not said yet what mends it".to_owned(),
        _ => "no released version mends it yet".to_owned(),
    };
    let exploited = vulnerability
        .exploited
        .as_ref()
        .map_or_default(|exploited| {
            format!(
                "; known exploited, in CISA's catalogue since {}",
                exploited.added
            )
        });
    format!(
        "{name}: {} of {}, {} by its sources: {mends}{exploited}",
        vulnerability.id,
        package(vulnerability),
        rated(vulnerability.rating)
    )
}

/// How a warning says a finding's rating: `rated high`, or `not rated`
/// where nobody has rated it yet ([`Rating`]'s `Display`).
fn rated(rating: Rating) -> String {
    match rating {
        Rating::Unknown => rating.to_string(),
        rated => format!("rated {rated}"),
    }
}

/// The error of `vulnerability`, malicious code.
fn malicious(name: &str, vulnerability: &Vulnerability) -> Warning {
    Warning::new(
        &warnings::MALICIOUS_COMPONENT,
        format!(
            "{name}: {} is malicious code, {}: take it out of the image",
            package(vulnerability),
            vulnerability.id
        ),
    )
}

/// The finding of a document a copy's supplier attached that holds part of
/// the image from every feed -- what it declares and the step cannot
/// assess, or the document, unread -- `supplier-document-unassessed`, held
/// until acknowledged (decision 0281, R7): its subject the copy and the
/// document, its facts the document's digest and what it leaves
/// unassessed, so that another release of it asks again.
fn unassessed_by_its_supplier(name: &str, unheld: &Unheld, weighing: Weighing) -> Warning {
    let (what, facts) = if let Some(why) = &unheld.unread {
        (
            format!("the image's bill refers to it and the step could not read it: {why}"),
            format!("{}\nunread", unheld.sha256),
        )
    } else {
        let listed: Vec<String> = unheld
            .components
            .iter()
            .map(|one| format!("{} ({})", one.component, one.why))
            .collect();
        let counted = if listed.len() == 1 {
            "1 component".to_owned()
        } else {
            format!("{} components", listed.len())
        };
        (
            format!(
                "it declares {counted} the step cannot assess, said of the document and \
                     not as the image's own: {}",
                listed.join("; ")
            ),
            std::iter::once(unheld.sha256.clone())
                .chain(unheld.components.iter().map(|one| one.component.clone()))
                .collect::<Vec<_>>()
                .join("\n"),
        )
    };
    Warning::held(
        &warnings::SUPPLIER_DOCUMENT_UNASSESSED,
        facts,
        format!(
            "{name}: the supplier's document {} of {}: {what}",
            unheld.document, unheld.subject
        ),
    )
    .of(format!("{} {}", unheld.subject, unheld.document))
    .weighed(weighed(&warnings::SUPPLIER_DOCUMENT_UNASSESSED, weighing))
}

/// The warning of `held`, a package of a hand list, weighed on the machine
/// `weighing` weighs by its entry's own impact.
fn against(name: &str, held: &Held, weighing: Weighing) -> Warning {
    let advised = &held.advised;
    let version = held
        .version
        .as_deref()
        .map_or_default(|version| format!(" {version}"));
    Warning::held(
        &warnings::SOFTWARE_AGAINST_PRINCIPLES,
        format!("{}\n{}", advised.package, advised.list.word()),
        format!(
            "{name}: {}{version} is {}: {} ({})",
            advised.package,
            advised.list.word(),
            advised.why,
            advised.decided
        ),
    )
    .of(advised.package)
    .weighed(weighed(&warnings::SOFTWARE_AGAINST_PRINCIPLES, weighing))
}

/// The finding of `lag`, a browser behind its maker, of the image `name`,
/// weighed on the machine `weighing` weighs where it is held: none where
/// the browser lacks nothing.
fn behind(name: &str, lag: &Lag, weighing: Weighing) -> Option<Warning> {
    let behind = lag.behind.as_ref()?;
    let newest = format!(
        "the newest of {}, {} of {}",
        lag.channel, lag.newest.version, lag.newest.day
    );
    if behind.level == Level::Hint {
        // The days and the day due are the first missing release's.
        let above = match behind.milestones {
            0 => String::new(),
            1 => ", a milestone above its own".to_owned(),
            more => format!(", {more} milestones above its own"),
        };
        let lacks = if behind.releases == 1 {
            format!("{newest}{above}, out {}", browser::days(behind.days))
        } else {
            format!(
                "{} releases of {}, the first {} of {}, out {}, the newest {} of {}{above}",
                behind.releases,
                lag.channel,
                behind.since.version,
                behind.since.day,
                browser::days(behind.days),
                lag.newest.version,
                lag.newest.day
            )
        };
        let first = if behind.releases == 1 {
            "it"
        } else {
            "the first"
        };
        return Some(Warning::new(
            &warnings::BROWSER_RELEASE_PENDING,
            format!(
                "{name}: {} {} lacks {lacks}: the intake takes {first} on {}",
                lag.browser, lag.version, behind.due
            ),
        ));
    }
    // Due at once, it weighs as an urgent finding does.
    let severity = if lag.urgent() {
        weighing.weighed(Severity::Critical)
    } else {
        weighed(&warnings::BROWSER_BEHIND, weighing)
    };
    let due = if behind.urgent.is_empty() {
        format!("was due by the intake on {}", behind.due)
    } else {
        format!("is due at once for the urgent {}", behind.urgent.join(", "))
    };
    let why = format!(
        "{} of {}, the first release it lacks, {due}",
        behind.since.version, behind.since.day
    );
    // Its facts name Google's newest milestone, not its newest release: an
    // acknowledgement lapses as the browser falls a milestone further
    // behind, not at each of Google's weekly releases (the coordinator's
    // ruling of 2026-12-28, point 2).
    Some(
        Warning::held(
            &warnings::BROWSER_BEHIND,
            format!(
                "{}\n{}\n{}\n{}",
                lag.package,
                lag.version,
                lag.newest.milestone,
                behind.urgent.join(" ")
            ),
            format!(
                "{name}: {} {} is {} behind {newest}: {why}",
                lag.browser,
                lag.version,
                behind.distance()
            ),
        )
        .of(&lag.package)
        .weighed(severity),
    )
}

/// The hint of `advised`, an advisory of maintenance.
fn unmaintained(name: &str, advised: &Maintenance) -> Warning {
    let beyond = advised
        .fixed
        .as_deref()
        .map_or_default(|fixed| format!(", not of {fixed} and later"));
    Warning::new(
        &warnings::COMPONENT_UNMAINTAINED,
        format!(
            "{name}: {} of the crate {} {}: RustSec's advisory of the kind `{}`{beyond}",
            advised.id, advised.package.name, advised.package.version, advised.informational
        ),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_catalogue::{Kind, Severity};
    use atomos_security_documents::cyclonedx;
    use atomos_security_documents::evidence::Writer;

    use super::{raised, subject};
    use crate::feeds::kev::Exploited;
    use crate::finding::{Advisory, Affected, Maintenance, Rating, Status, Vulnerability};
    use crate::level::Weighing;
    use crate::principles::{AGAINST_PRINCIPLES, held};
    use crate::report::{Assessed, Counts, Described, Image};

    fn bill(components: &str) -> cyclonedx::Document {
        let text = format!(
            "{{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", \"version\": 1, \
             \"components\": [{components}]}}"
        );
        cyclonedx::read(text.as_bytes())
            .and_then(|read| read.attributed(Writer::Atomos))
            .expect("a bill")
    }

    fn image(vulnerabilities: Vec<Vulnerability>, maintenance: Vec<Maintenance>) -> Image {
        Image {
            bill_of_materials: "gw.cdx.json".to_owned(),
            image: Some(Described {
                name: "gw".to_owned(),
                sha256: None,
            }),
            release: Some("trixie".to_owned()),
            assessed: Assessed::default(),
            counts: Counts::of(&vulnerabilities),
            vulnerabilities,
            maintenance,
            unassessed: Vec::new(),
            supplied: Vec::new(),
            analysed: Vec::new(),
            browsers: Vec::new(),
        }
    }

    fn vulnerability(id: &str, rating: Rating, status: Status) -> Vulnerability {
        Vulnerability {
            id: id.to_owned(),
            rating,
            status,
            fixed: (status == Status::Fixable).then(|| "1:9.7p1-7".to_owned()),
            ..crate::finding::tests::vulnerability()
        }
    }

    #[test]
    fn each_level_is_raised_as_its_entry_and_the_hints_said_once() {
        // Requirement: each finding of the step is an entry of the one
        // catalogue at its level (decision 0162, Q-479; 0154): a warning
        // held with its subject and severity, an error refused, the hints
        // said once. Technique: equivalence partitioning, one finding of
        // each level and two hints. Oracle: the catalogue's kinds.
        let mut crate_of = vulnerability("MAL-2024-1", Rating::Critical, Status::Unfixed);
        crate_of.package = Affected {
            ecosystem: "crates.io".to_owned(),
            name: "evil".to_owned(),
            version: "0.1.0".to_owned(),
            upstream: None,
            fork: None,
            binaries: BTreeSet::new(),
            carried_by: BTreeSet::new(),
            declared_by: std::collections::BTreeSet::new(),
        };
        crate_of.advisory = Some(Advisory {
            malicious: true,
            ..Advisory::default()
        });
        let mut exploited = vulnerability("CVE-2024-6387", Rating::High, Status::Fixable);
        exploited.exploited = Some(Exploited {
            added: "2024-07-01".to_owned(),
            due: None,
            ransomware: false,
        });
        let found = raised(
            &image(
                vec![
                    crate_of,
                    exploited,
                    vulnerability("CVE-1", Rating::Low, Status::Unfixed),
                    vulnerability("CVE-2", Rating::Negligible, Status::Unfixed),
                ],
                Vec::new(),
            ),
            Weighing {
                exposure: Severity::Low,
                tier: atomos_config::risk::Tier::Micro,
            },
            &[],
        );
        let said: Vec<(&str, Kind, Option<&str>, Option<Severity>)> = found
            .iter()
            .map(|warning| {
                (
                    warning.id(),
                    warning.entry.kind,
                    warning.subject.as_deref(),
                    warning.severity,
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                ("malicious-component", Kind::Refused, None, None),
                (
                    "known-vulnerability",
                    Kind::Held,
                    Some("CVE-2024-6387 openssh 1:9.2p1-2"),
                    Some(Severity::High)
                ),
                (
                    "vulnerabilities-of-little-weight",
                    Kind::Information,
                    None,
                    None
                ),
            ]
        );
        assert_eq!(
            found[0].text,
            "gw: the crate evil 0.1.0 is malicious code, MAL-2024-1: take it out of the image"
        );
        assert_eq!(
            found[1].text,
            "gw: CVE-2024-6387 of openssh 1:9.2p1-2, rated high by its sources: 1:9.7p1-7 mends \
             it; known exploited, in CISA's catalogue since 2024-07-01"
        );
        assert!(
            found[2]
                .text
                .starts_with("gw: 2 vulnerabilities weigh little on this machine"),
            "{}",
            found[2].text
        );
    }

    #[test]
    fn an_acknowledgement_s_facts_change_with_what_mends_a_vulnerability_alone() {
        // Requirement: an acknowledgement answers the facts it was given
        // for and lapses the day they change (evening item 3.4 (a)) -- a
        // version that mends what had no mend, another version held --
        // never with a feed's scores or wording. Technique: metamorphic --
        // a change of each kind, the digest compared. Oracle: the facts'
        // definition.
        let digest = |vulnerability: Vulnerability| {
            let found = raised(
                &image(vec![vulnerability], Vec::new()),
                Weighing::UNKNOWN,
                &[],
            );
            assert_eq!(found.len(), 1, "{found:?}");
            found[0].digest().expect("held for its facts")
        };
        let unfixed = || vulnerability("CVE-1", Rating::High, Status::Unfixed);
        let before = digest(unfixed());
        let mut rescored = unfixed();
        rescored.rating = Rating::Critical;
        rescored.description = "said otherwise".to_owned();
        rescored.epss = Some(crate::feeds::epss::Likelihood {
            probability: 1,
            percentile: 1,
        });
        assert_eq!(digest(rescored), before, "a feed's scores are no facts");
        let mut mended = unfixed();
        mended.status = Status::Fixable;
        mended.fixed = Some("2".to_owned());
        assert_ne!(digest(mended), before, "a version mends it now");
        let mut other = unfixed();
        other.package.version = "1:9.2p1-3".to_owned();
        assert_ne!(digest(other), before, "another version held");
        // A score at the urgent boundary is a fact: below it, none.
        let scored = |score| {
            let mut scored = unfixed();
            scored.cvss = Some(crate::finding::Cvss {
                version: "3.1".to_owned(),
                vector: String::new(),
                score,
                source: "nvd.nist.gov".to_owned(),
                primary: true,
            });
            digest(scored)
        };
        assert_eq!(scored(89), before, "a score below 9.0 is no fact");
        assert_ne!(scored(90), before, "a score of 9.0 makes it urgent");
    }

    #[test]
    fn a_hand_list_s_package_and_an_unmaintained_crate_are_said_as_theirs() {
        // Requirement: the hand list "against atomos's principles" raises a
        // warning held until acknowledged, its subject the package (decision
        // 0162, 0300 point 12); an advisory of maintenance is a hint
        // (decision 0287). Technique: one of each. Oracle: the catalogue.
        let maintenance = Maintenance {
            id: "RUSTSEC-2024-0001".to_owned(),
            aliases: BTreeSet::new(),
            package: Affected {
                ecosystem: "crates.io".to_owned(),
                name: "old".to_owned(),
                version: "1.0.0".to_owned(),
                upstream: None,
                fork: None,
                binaries: BTreeSet::new(),
                carried_by: BTreeSet::new(),
                declared_by: std::collections::BTreeSet::new(),
            },
            informational: "unmaintained".to_owned(),
            status: Status::Fixable,
            fixed: Some("2.0.0".to_owned()),
            rating: None,
            description: String::new(),
            sources: BTreeSet::new(),
        };
        let bill = bill(
            "{\"type\": \"application\", \"name\": \"python3\", \"version\": \"3.13.5-1\", \
             \"purl\": \"pkg:deb/debian/python3@3.13.5-1?arch=amd64\"}",
        );
        let found = raised(
            &image(Vec::new(), vec![maintenance]),
            Weighing::UNKNOWN,
            &held(&bill, AGAINST_PRINCIPLES),
        );
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].id(), "software-against-principles");
        assert_eq!(found[0].subject.as_deref(), Some("python3"));
        // Weighed as every held finding of a configuration is: its entry's
        // own impact, medium, raised by the most exposed machine's exposure
        // against the largest scale (atomos_config::risk::judged's matrix).
        assert_eq!(
            found[0].severity,
            Some(atomos_config::risk::severity(
                atomos_config::risk::exposed(Severity::Medium, Severity::Critical),
                atomos_config::risk::Tier::Large
            ))
        );
        assert_eq!(
            found[0].text,
            "gw: python3 3.13.5-1 is against atomos's principles: no compilers or languages are \
             in an image: foreign programs, and the languages they are written in, run in the \
             dev environments (decision 0300, point 12)"
        );
        assert_eq!(found[1].id(), "component-unmaintained");
        assert_eq!(
            found[1].text,
            "gw: RUSTSEC-2024-0001 of the crate old 1.0.0: RustSec's advisory of the kind \
             `unmaintained`, not of 2.0.0 and later"
        );
        assert_eq!(
            subject(&vulnerability("CVE-9", Rating::Low, Status::Unfixed)),
            "CVE-9 openssh 1:9.2p1-2"
        );
    }

    #[test]
    fn a_warning_says_what_mends_its_vulnerability_or_that_nothing_does_yet() {
        // Requirement: a warning says the version held, its rating and what
        // mends it -- or that nothing does yet, or that its publisher has
        // not said -- of a package, an upstream release atomos built, or a
        // crate (decision 0162). Technique: equivalence partitioning over
        // the status and the kind of package, on an image its bill alone
        // names. Oracle: the words, written by hand.
        let critical = |status| vulnerability("CVE-7", Rating::Critical, status);
        let mut built = critical(Status::Unfixed);
        built.package.name = "zfs-linux".to_owned();
        built.package.version = "2.4.5".to_owned();
        built.package.upstream = Some("OpenZFS".to_owned());
        let mut undetermined = critical(Status::Undetermined);
        undetermined.package.ecosystem = "crates.io".to_owned();
        undetermined.package.name = "smallvec".to_owned();
        undetermined.package.version = "1.4.0".to_owned();
        let mut unnamed = image(vec![built, undetermined], Vec::new());
        unnamed.image = None;
        let texts: Vec<String> = raised(&unnamed, Weighing::UNKNOWN, &[])
            .into_iter()
            .map(|warning| warning.text)
            .collect();
        assert_eq!(
            texts,
            [
                "gw.cdx.json: CVE-7 of zfs-linux (OpenZFS 2.4.5), rated critical by its sources: \
                 no released version mends it yet",
                "gw.cdx.json: CVE-7 of the crate smallvec 1.4.0, rated critical by its sources: \
                 its publisher has not said yet what mends it",
            ]
        );
    }

    #[test]
    fn a_go_module_s_finding_names_the_module_the_fork_linked_and_the_standard_library() {
        // Requirement: a finding of a module of Go's is named as a crate's
        // is -- the module and the version its programs link, a fork linked
        // in its place beside it, Go's standard library by its name -- its
        // subject the module and that version (roadmap M4.82). Technique:
        // equivalence partitioning over the kinds of module. Oracle: the
        // words, written by hand.
        let go = |name: &str, version: &str, fork: Option<&str>| {
            let mut found = vulnerability("GO-2026-1", Rating::Critical, Status::Fixable);
            found.package = Affected {
                ecosystem: "Go".to_owned(),
                name: name.to_owned(),
                version: version.to_owned(),
                upstream: None,
                fork: fork.map(str::to_owned),
                binaries: BTreeSet::new(),
                carried_by: BTreeSet::from(["k3s".to_owned()]),
                declared_by: BTreeSet::new(),
            };
            found.fixed = Some("2.3.9".to_owned());
            found
        };
        let found = raised(
            &image(
                vec![
                    go(
                        "github.com/containerd/containerd/v2",
                        "v2.3.8-k3s1",
                        Some("github.com/k3s-io/containerd/v2"),
                    ),
                    go("stdlib", "go1.26.12", None),
                    go("golang.org/x/net", "v0.60.0", None),
                ],
                Vec::new(),
            ),
            Weighing::UNKNOWN,
            &[],
        );
        let said: Vec<(&str, Option<&str>, &str)> = found
            .iter()
            .map(|warning| {
                (
                    warning.id(),
                    warning.subject.as_deref(),
                    warning.text.as_str(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                (
                    "vulnerable-package",
                    Some("github.com/containerd/containerd/v2 v2.3.8-k3s1"),
                    "gw: GO-2026-1 of the Go module github.com/containerd/containerd/v2, linked as \
                     its fork github.com/k3s-io/containerd/v2 v2.3.8-k3s1, rated critical by its \
                     sources: 2.3.9 mends it"
                ),
                (
                    "vulnerable-package",
                    Some("stdlib go1.26.12"),
                    "gw: GO-2026-1 of Go's standard library go1.26.12, rated critical by its \
                     sources: 2.3.9 mends it"
                ),
                (
                    "vulnerable-package",
                    Some("golang.org/x/net v0.60.0"),
                    "gw: GO-2026-1 of the Go module golang.org/x/net v0.60.0, rated critical by \
                     its sources: 2.3.9 mends it"
                ),
            ]
        );
    }

    #[test]
    fn one_hint_a_package_of_no_version_and_a_crate_beyond_no_version_are_said_alike() {
        // Requirement: the hints are said once for the image, in the number
        // there is (Q-479's info); a hand list's package is said whether or
        // not the bill names its version; an advisory of maintenance with
        // no version beyond it says none. Technique: boundary -- one hint;
        // the optional parts absent. Oracle: the words, written by hand.
        let maintenance = Maintenance {
            id: "RUSTSEC-2024-0002".to_owned(),
            aliases: BTreeSet::new(),
            package: Affected {
                ecosystem: "crates.io".to_owned(),
                name: "gone".to_owned(),
                version: "0.1.0".to_owned(),
                upstream: None,
                fork: None,
                binaries: BTreeSet::new(),
                carried_by: BTreeSet::new(),
                declared_by: std::collections::BTreeSet::new(),
            },
            informational: "notice".to_owned(),
            status: Status::Unfixed,
            fixed: None,
            rating: None,
            description: String::new(),
            sources: BTreeSet::new(),
        };
        let bill = bill(
            "{\"type\": \"application\", \"name\": \"nodejs\", \
             \"purl\": \"pkg:deb/debian/nodejs?arch=amd64\"}",
        );
        let found = raised(
            &image(
                vec![vulnerability("CVE-3", Rating::Negligible, Status::Unfixed)],
                vec![maintenance],
            ),
            Weighing::UNKNOWN,
            &held(&bill, AGAINST_PRINCIPLES),
        );
        let texts: Vec<&str> = found.iter().map(|warning| warning.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "gw: nodejs is against atomos's principles: no compilers or languages are in an \
                 image: foreign programs, and the languages they are written in, run in the dev \
                 environments (decision 0300, point 12)",
                "gw: 1 vulnerability weighs little on this machine -- each mended by no released \
                 version and weighed below high by the risk analysis, or held unimportant by its \
                 distribution for its build: the report lists every one",
                "gw: RUSTSEC-2024-0002 of the crate gone 0.1.0: RustSec's advisory of the kind `notice`",
            ]
        );
        // The hand list's finding answers its package whatever version.
        let versioned = bill_of_python("3.13.5-1");
        let other = bill_of_python("3.13.6-1");
        let digest = |bill: &cyclonedx::Document| {
            raised(
                &image(Vec::new(), Vec::new()),
                Weighing::UNKNOWN,
                &held(bill, AGAINST_PRINCIPLES),
            )[0]
            .digest()
        };
        assert_eq!(digest(&versioned), digest(&other));
    }

    #[test]
    fn the_warnings_of_one_package_at_one_version_are_one_finding_and_the_urgent_their_own() {
        // Requirement: one finding for one root cause (Q-617; the
        // coordinator's ruling 1 on the review of 2026-12-25): the warnings
        // not urgent of one package at one version are one
        // `vulnerable-package`, its subject the package and the version, its
        // severity the most severe one's, its facts each one's; an urgent
        // vulnerability stays its own `known-vulnerability`; another version
        // of the package is another finding. Technique: equivalence
        // partitioning -- one package of one warning, of two, an urgent one,
        // a second version -- and metamorphic: a warning more of the package
        // changes the facts its acknowledgement answers. Oracle: the
        // catalogue, the risk matrix, the words written by hand.
        let fixable = vulnerability("CVE-3", Rating::Low, Status::Fixable);
        let critical = vulnerability("CVE-4", Rating::Critical, Status::Unfixed);
        let mut exploited = vulnerability("CVE-5", Rating::Medium, Status::Unfixed);
        exploited.exploited = Some(Exploited {
            added: "2026-11-02".to_owned(),
            due: None,
            ransomware: false,
        });
        let mut other = vulnerability("CVE-6", Rating::High, Status::Fixable);
        other.package.version = "1:9.6p1-1".to_owned();
        let household = Weighing {
            exposure: Severity::Low,
            tier: atomos_config::risk::Tier::Micro,
        };
        let found = raised(
            &image(
                vec![critical.clone(), exploited, fixable.clone(), other],
                Vec::new(),
            ),
            household,
            &[],
        );
        let said: Vec<(&str, Option<&str>, Option<Severity>)> = found
            .iter()
            .map(|warning| (warning.id(), warning.subject.as_deref(), warning.severity))
            .collect();
        assert_eq!(
            said,
            [
                (
                    "known-vulnerability",
                    Some("CVE-5 openssh 1:9.2p1-2"),
                    Some(household.weighed(Severity::Critical))
                ),
                (
                    "vulnerable-package",
                    Some("openssh 1:9.2p1-2"),
                    Some(household.weighed(Severity::Critical))
                ),
                (
                    "vulnerable-package",
                    Some("openssh 1:9.6p1-1"),
                    Some(household.weighed(Severity::High))
                ),
            ]
        );
        assert_eq!(
            found[1].text,
            "gw: openssh 1:9.2p1-2 holds 2 known vulnerabilities this machine holds back, 1 of \
             them mended by a released version -- the most severe CVE-4, rated critical by its \
             sources: the report lists every one"
        );
        assert_eq!(
            found[2].text,
            "gw: CVE-6 of openssh 1:9.6p1-1, rated high by its sources: 1:9.7p1-7 mends it"
        );
        let alone = raised(&image(vec![critical], Vec::new()), household, &[]);
        assert_eq!(alone[0].subject, found[1].subject);
        assert_ne!(
            alone[0].digest(),
            found[1].digest(),
            "a warning more of the package is a fact more"
        );
        let reordered = raised(
            &image(
                vec![
                    fixable,
                    vulnerability("CVE-4", Rating::Critical, Status::Unfixed),
                ],
                Vec::new(),
            ),
            household,
            &[],
        );
        assert_eq!(
            reordered[0].digest(),
            found[1].digest(),
            "the facts are each vulnerability's, whatever the report's order"
        );
    }

    fn bill_of_python(version: &str) -> cyclonedx::Document {
        bill(&format!(
            "{{\"type\": \"application\", \"name\": \"python3\", \"version\": \"{version}\", \
             \"purl\": \"pkg:deb/debian/python3@{version}?arch=amd64\"}}"
        ))
    }

    /// Requirement: a warning says a finding's rating as a person reads
    /// it -- `rated high`, and `not rated` where nobody has rated it, never
    /// `rated unknown` (clarity round 6, T6). Technique: exhaustive over
    /// the ratings. Oracle: `Rating`'s `Display`, the standard's table.
    #[test]
    fn a_warning_says_a_rating_or_that_nobody_rated_it() {
        for (rating, said) in [
            (Rating::Critical, "rated critical"),
            (Rating::High, "rated high"),
            (Rating::Medium, "rated medium"),
            (Rating::Low, "rated low"),
            (Rating::Negligible, "rated negligible"),
            (Rating::Unknown, "not rated"),
        ] {
            assert_eq!(super::rated(rating), said);
        }
    }

    /// Verifies: REQ-SCAN-78. Technique: decision-table. Oracle: specification.
    #[test]
    fn each_run_of_a_project_s_scanner_that_leaves_results_open_is_one_finding_of_its_copy() {
        // What decides it: REQ-SCAN-78 and decision 0281, R7 -- one finding per run and subject,
        // with its count and its rules (Q-617) -- and decision 0154: held where the results bear
        // on security or correctness, or may, information where they bear on neither; a run that
        // did not end says nothing of what is open and is held; one that leaves nothing open
        // raises nothing; what the log suppresses itself is counted, never lowers one.
        use crate::supplied::{Analysed, Ruled};
        let run =
            |run: usize, rules: &[(Option<&str>, usize)], bearing: bool, completed| Analysed {
                subject: "/usr/local/bin/shop".to_owned(),
                document: "reports/shop.sarif".to_owned(),
                sha256: "cd".repeat(32),
                run,
                tool: "CodeQL".to_owned(),
                version: (run == 1).then(|| "2.20.1".to_owned()),
                completed,
                open: rules.iter().map(|(_, open)| open).sum(),
                rules: rules
                    .iter()
                    .map(|(rule, open)| Ruled {
                        rule: rule.map(str::to_owned),
                        open: *open,
                    })
                    .collect(),
                suppressed: usize::from(run == 1),
                bearing,
            };
        let mut scanned = image(Vec::new(), Vec::new());
        scanned.analysed = vec![
            run(1, &[(Some("js/xss"), 2), (None, 1)], true, true),
            run(2, &[(Some("js/unused-local"), 1)], false, true),
            run(3, &[], false, false),
            run(4, &[], true, true),
        ];
        let found = raised(
            &scanned,
            Weighing {
                exposure: Severity::Low,
                tier: atomos_config::risk::Tier::Micro,
            },
            &[],
        );
        let said: Vec<_> = found
            .iter()
            .map(|warning| {
                (
                    warning.id(),
                    warning.entry.kind,
                    warning.subject.as_deref(),
                    warning.facts.as_deref(),
                    warning.text.as_str(),
                )
            })
            .collect();
        let digest = "cd".repeat(32);
        assert_eq!(
            said,
            [
                (
                    "scanner-results-open",
                    Kind::Held,
                    Some("/usr/local/bin/shop reports/shop.sarif CodeQL"),
                    Some(format!("{digest}\njs/xss 2\n- 1").as_str()),
                    "gw: CodeQL 2.20.1's run 1 of /usr/local/bin/shop, in reports/shop.sarif: 3 \
                     results open: js/xss (2), of no rule (1); 1 of them suppressed by the log \
                     itself, and open all the same"
                ),
                (
                    "scanner-results-noted",
                    Kind::Information,
                    None,
                    None,
                    "gw: CodeQL's run 2 of /usr/local/bin/shop, in reports/shop.sarif: 1 result \
                     open: js/unused-local (1)"
                ),
                (
                    "scanner-results-open",
                    Kind::Held,
                    Some("/usr/local/bin/shop reports/shop.sarif CodeQL run 3"),
                    Some(format!("{digest}\nunended").as_str()),
                    "gw: CodeQL's run 3 of /usr/local/bin/shop, in reports/shop.sarif: the run did \
                     not end, and says nothing of what is open"
                ),
            ]
        );
    }

    #[test]
    fn a_supplier_s_document_that_holds_part_of_the_image_is_its_own_finding() {
        // Requirement: a document a copy's supplier attached that declares
        // what no feed can be held to, or that the step could not read, is a
        // finding of its own, held until acknowledged -- its subject the
        // copy and the document, its facts the document's digest and what
        // it leaves unassessed -- never the image's own no verdict (decision
        // 0281, R7; roadmap M4.105). Technique: partitions -- unread, one
        // component, two. Oracle: the catalogue's entry; the rule's text.
        use crate::matching::{Reason, Unassessed};
        use crate::supplied::Unheld;
        let unassessed = |component: &str| Unassessed {
            component: component.to_owned(),
            reason: Reason::NoFeed,
            why: "a package of `npm`".to_owned(),
        };
        let unheld = |document: &str, unread: Option<&str>, components: &[&str]| Unheld {
            subject: "/usr/local/bin/shop".to_owned(),
            document: document.to_owned(),
            sha256: "ab".repeat(32),
            unread: unread.map(str::to_owned),
            components: components.iter().map(|one| unassessed(one)).collect(),
        };
        let mut held_by = image(Vec::new(), Vec::new());
        held_by.supplied = vec![
            unheld("./vendor/gone.json", Some("it does not read"), &[]),
            unheld("./vendor/one.cdx.json", None, &["left-pad"]),
            unheld("./vendor/two.cdx.json", None, &["left-pad", "right-pad"]),
        ];
        let found = raised(
            &held_by,
            Weighing {
                exposure: Severity::Low,
                tier: atomos_config::risk::Tier::Micro,
            },
            &[],
        );
        let said: Vec<_> = found
            .iter()
            .map(|warning| {
                (
                    warning.id(),
                    warning.entry.kind,
                    warning.subject.as_deref(),
                    warning.facts.as_deref(),
                    warning.text.as_str(),
                )
            })
            .collect();
        let facts = |rest: &str| format!("{}\n{rest}", "ab".repeat(32));
        assert_eq!(
            said,
            [
                (
                    "supplier-document-unassessed",
                    Kind::Held,
                    Some("/usr/local/bin/shop ./vendor/gone.json"),
                    Some(facts("unread").as_str()),
                    "gw: the supplier's document ./vendor/gone.json of /usr/local/bin/shop: the \
                     image's bill refers to it and the step could not read it: it does not read"
                ),
                (
                    "supplier-document-unassessed",
                    Kind::Held,
                    Some("/usr/local/bin/shop ./vendor/one.cdx.json"),
                    Some(facts("left-pad").as_str()),
                    "gw: the supplier's document ./vendor/one.cdx.json of /usr/local/bin/shop: it \
                     declares 1 component the step cannot assess, said of the document and not \
                     as the image's own: left-pad (a package of `npm`)"
                ),
                (
                    "supplier-document-unassessed",
                    Kind::Held,
                    Some("/usr/local/bin/shop ./vendor/two.cdx.json"),
                    Some(facts("left-pad\nright-pad").as_str()),
                    "gw: the supplier's document ./vendor/two.cdx.json of /usr/local/bin/shop: it \
                     declares 2 components the step cannot assess, said of the document and not \
                     as the image's own: left-pad (a package of `npm`); right-pad (a package of \
                     `npm`)"
                ),
            ]
        );
        assert!(
            found.iter().all(|warning| warning.severity.is_some()),
            "each weighed on the machine"
        );
    }

    /// Verifies: REQ-SCAN-149. A browser behind its maker is said with the
    /// milestones it lacks, one or none, "at least" where the listing begins
    /// after it, and why it is due -- the intake's week passed, or at once for
    /// its urgent findings, which weigh it critical as every urgent finding is.
    /// Technique: decision table over the milestones, the listing's start and
    /// the urgent findings. Oracle: the texts written by hand, the severity by
    /// the one weighing.
    #[test]
    fn a_browser_behind_says_its_milestones_and_what_makes_it_due() {
        use crate::browser::{Behind, Dated, Lag};
        use crate::level::Level;

        let lag = |milestones: u64, at_least: bool, urgent: &[&str]| Lag {
            browser: "Chromium".to_owned(),
            package: "chromium 159.0.8154.107-1~deb13u1".to_owned(),
            version: "159.0.8154.107".to_owned(),
            channel: "Google's Stable for Linux".to_owned(),
            newest: Dated {
                version: "160.0.8195.40".to_owned(),
                milestone: 160,
                day: "2026-12-20".to_owned(),
            },
            of: "2026-12-28".to_owned(),
            behind: Some(Behind {
                since: Dated {
                    version: "159.0.8154.112".to_owned(),
                    milestone: 159,
                    day: "2026-12-17".to_owned(),
                },
                days: 11,
                at_least,
                releases: 2,
                milestones,
                due: "2026-12-24".to_owned(),
                urgent: urgent.iter().map(|id| (*id).to_owned()).collect(),
                level: Level::Warning,
            }),
        };
        let lacks = "behind the newest of Google's Stable for Linux, 160.0.8195.40 of \
                     2026-12-20: 159.0.8154.112 of 2026-12-17, the first release it lacks,";
        let unknown = Weighing::UNKNOWN;
        for (lag, said, severity) in [
            (
                lag(0, false, &[]),
                format!("is 11 days {lacks} was due by the intake on 2026-12-24"),
                unknown.weighed(Severity::High),
            ),
            (
                lag(1, true, &[]),
                format!(
                    "is 1 milestone and at least 11 days {lacks} was due by the intake on \
                     2026-12-24"
                ),
                unknown.weighed(Severity::High),
            ),
            (
                lag(1, false, &["CVE-2026-1", "CVE-2026-2"]),
                format!(
                    "is 1 milestone and 11 days {lacks} is due at once for the urgent \
                     CVE-2026-1, CVE-2026-2"
                ),
                unknown.weighed(Severity::Critical),
            ),
        ] {
            let mut kiosk = image(Vec::new(), Vec::new());
            kiosk.browsers = vec![lag];
            let raised = raised(&kiosk, unknown, &[]);
            assert_eq!(
                raised
                    .iter()
                    .map(|warning| (warning.id(), warning.text.as_str(), warning.severity))
                    .collect::<Vec<_>>(),
                [(
                    "browser-behind",
                    format!("gw: Chromium 159.0.8154.107 {said}").as_str(),
                    Some(severity)
                )]
            );
        }
    }

    /// Verifies: REQ-SCAN-149. A browser within its week is said by the
    /// first release it lacks -- the one its days and its day due are of --
    /// the newest beside it where it lacks several, and the milestones it
    /// lacks, which hold nothing back within the week. Technique: partition
    /// by how many releases it lacks, one and more, and by milestones
    /// lacked, none, one and several. Oracle: specification, the texts
    /// written by hand.
    #[test]
    fn a_hint_names_the_first_release_lacked_and_the_milestones_above() {
        use crate::browser::{Behind, Dated, Lag};
        use crate::level::Level;

        let dated = |version: &str, milestone: u64, day: &str| Dated {
            version: version.to_owned(),
            milestone,
            day: day.to_owned(),
        };
        let lag = |held: &str, newest: Dated, since: Dated, releases: usize, milestones: u64| Lag {
            browser: "Chromium".to_owned(),
            package: format!("chromium {held}-1~deb13u1"),
            version: held.to_owned(),
            channel: "Google's Stable for Linux".to_owned(),
            newest,
            of: "2026-12-17".to_owned(),
            behind: Some(Behind {
                since,
                days: 2,
                at_least: false,
                releases,
                milestones,
                due: "2026-12-22".to_owned(),
                urgent: Vec::new(),
                level: Level::Hint,
            }),
        };
        for (lag, said) in [
            (
                lag(
                    "159.0.8154.58",
                    dated("159.0.8154.112", 159, "2026-12-17"),
                    dated("159.0.8154.107", 159, "2026-12-15"),
                    2,
                    0,
                ),
                "gw: Chromium 159.0.8154.58 lacks 2 releases of Google's Stable for Linux, the \
                 first 159.0.8154.107 of 2026-12-15, out 2 days, the newest 159.0.8154.112 of \
                 2026-12-17: the intake takes the first on 2026-12-22",
            ),
            (
                lag(
                    "159.0.8154.112",
                    dated("160.0.8195.20", 160, "2026-12-15"),
                    dated("160.0.8195.20", 160, "2026-12-15"),
                    1,
                    1,
                ),
                "gw: Chromium 159.0.8154.112 lacks the newest of Google's Stable for Linux, \
                 160.0.8195.20 of 2026-12-15, a milestone above its own, out 2 days: the intake \
                 takes it on 2026-12-22",
            ),
            (
                lag(
                    "157.0.8103.50",
                    dated("159.0.8154.112", 159, "2026-12-17"),
                    dated("159.0.8154.107", 159, "2026-12-15"),
                    2,
                    2,
                ),
                "gw: Chromium 157.0.8103.50 lacks 2 releases of Google's Stable for Linux, the \
                 first 159.0.8154.107 of 2026-12-15, out 2 days, the newest 159.0.8154.112 of \
                 2026-12-17, 2 milestones above its own: the intake takes the first on 2026-12-22",
            ),
        ] {
            let mut kiosk = image(Vec::new(), Vec::new());
            kiosk.browsers = vec![lag];
            let raised = raised(&kiosk, Weighing::UNKNOWN, &[]);
            assert_eq!(
                raised
                    .iter()
                    .map(|warning| (warning.id(), warning.text.as_str()))
                    .collect::<Vec<_>>(),
                [("browser-release-pending", said)]
            );
        }
    }
}
