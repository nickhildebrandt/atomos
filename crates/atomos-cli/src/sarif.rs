// SPDX-License-Identifier: Apache-2.0

//! The findings a command says, written as SARIF 2.1.0 for code scanning
//! (`--report sarif=<file>` of `atomos validate`, `atomos build` and
//! `atomos test`; [decision 0281](../../../docs/decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md)
//! R9, roadmap M4.106): each at the line of the configuration that raised
//! it, so that a forge shows it on that line.
//!
//! - **What is written** is what the command says, and nothing else: the
//!   one collection of the run's findings ([`crate::findings`]) -- every
//!   finding it said ([`Findings::said`]), every finding it stopped at
//!   ([`Findings::refused`]) and every refusal at a line of a file it read
//!   ([`Findings::refused`]) -- each once, however many machines of a
//!   project raise it at a line of the project's file.
//! - **Each by its entry of the catalogue** (decision 0154): the rule is
//!   the entry, by its identifier and title, its page named; the level is
//!   the word the command labels it with ([`level`]): `error` for a
//!   refusal, `warning` for what is held or met, `note` for information.
//! - **At its line**: the file a person edits -- the machine's, or the
//!   project's where the value is the project's -- by a URI relative to the
//!   folder the command ran in, its line and its column counted in
//!   characters, as atomos counts them; the field that raised it as a
//!   logical location. A finding of no line is shown at its file's first:
//!   GitHub's code scanning takes no result without one.
//! - **One identity across runs** (`partialFingerprints`): the file, the
//!   entry and its subject -- what an acknowledgement answers (decision
//!   0281, R7); of a finding with no subject, the field that raised it; of
//!   one with neither, its words. Never its line, so that a line added
//!   above it is still the same finding, as is one reworded that has a
//!   subject or a field.
//! - **What is acknowledged** is suppressed, `external`, its justification
//!   the configuration's reason: still written, as a forge keeps the
//!   reason beside it. Every finding says how it is answered: one held and
//!   answered by nothing has an empty list of suppressions, which SARIF
//!   reads as "looked at, and not suppressed".
//! - **Most severe first**: errors, then warnings, each by the severity
//!   the risk analysis weighed, then notes -- GitHub keeps the first 5,000
//!   results of a run and shows the first location of each, which is the
//!   one place each is written with.

use std::path::Path;
use std::sync::PoisonError;

use anyhow::{Context as _, Error};
use atomos_catalogue::{Category, Entry, Kind};
use atomos_config::error::Location;
use atomos_security_documents::sarif::{
    self, ArtifactLocation, AutomationDetails, ColumnKind, Finding, Invocation, Level, Log,
    LogicalLocation, Message, Notification, PhysicalLocation, PropertyBag, Region,
    ReportingDescriptor, Run, Suppression, SuppressionKind, SuppressionStatus, Tool, ToolComponent,
};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::findings::{Findings, Found};

/// The name each finding's identity is written under among its
/// `partialFingerprints`, its version last (SARIF §3.27.17).
pub(crate) const IDENTITY: &str = "atomosFinding/v1";

/// The domain of the digest a finding's identity is written as: what kind
/// of name it is, the framing's first field.
const IDENTITY_DOMAIN: &str = "atomos finding identity";

impl Findings {
    /// The log of what was kept, of `command` -- run in the folder `root`
    /// -- which ended in `failure` where it failed after it judged every
    /// machine it read, otherwise than at what it found: one run. A finding
    /// kept twice -- said, and stopped at -- is written once, as the more
    /// severe.
    pub(crate) fn log(&self, command: Command<'_>, root: &Path, failure: Option<&str>) -> Log {
        let mut kept: Vec<(ArtifactLocation, Found)> = self
            .kept()
            .iter()
            .map(|found| (ArtifactLocation::of(&found.file, root), found.clone()))
            .collect();
        // The same finding at the same place side by side, the more
        // severe first, which is the one kept; then in the order said.
        kept.sort_by(|(one_at, one), (other_at, other)| {
            (&one_at.uri, one.at, one.entry.id, &one.subject, &one.text)
                .cmp(&(
                    &other_at.uri,
                    other.at,
                    other.entry.id,
                    &other.subject,
                    &other.text,
                ))
                .then_with(|| other.level().cmp(&one.level()))
        });
        kept.dedup_by(|(later_at, later), (kept_at, kept)| {
            (
                &later_at.uri,
                later.at,
                later.entry.id,
                &later.subject,
                &later.text,
            ) == (
                &kept_at.uri,
                kept.at,
                kept.entry.id,
                &kept.subject,
                &kept.text,
            )
        });
        kept.sort_by(|(_, one), (_, other)| one.order().cmp(&other.order()));
        let mut entries: Vec<&'static Entry> = kept.iter().map(|(_, found)| found.entry).collect();
        entries.sort_by_key(|entry| entry.id);
        entries.dedup_by_key(|entry| entry.id);
        let results = kept
            .iter()
            .map(|(at, found)| result(found, at.clone(), &entries, root))
            .collect();
        Log::of(vec![Run {
            tool: Tool {
                driver: ToolComponent {
                    name: "atomos".to_owned(),
                    guid: None,
                    version: Some(atomos_version::STATED.to_owned()),
                    semantic_version: None,
                    information_uri: None,
                    rules: entries.iter().map(|entry| rule(entry)).collect(),
                },
                extensions: Vec::new(),
            },
            // Whole: a run that failed before it judged every machine it
            // read writes no log ([`reported`]).
            results: Some(results),
            column_kind: Some(ColumnKind::UnicodeCodePoints),
            original_uri_base_ids: std::iter::once((
                sarif::SOURCE_ROOT.to_owned(),
                ArtifactLocation::base(root),
            ))
            .collect(),
            automation_details: Some(AutomationDetails {
                id: Some(command.category(root)),
            }),
            artifacts: Vec::new(),
            invocations: vec![Invocation {
                execution_successful: failure.is_none(),
                // What it refused at no line, and why it failed: each an
                // error the forge shows beside the run.
                tool_execution_notifications: self
                    .unplaced
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .iter()
                    .map(String::as_str)
                    .chain(failure)
                    .map(|why| Notification {
                        message: Message::text(why),
                        level: Some(Level::Error),
                    })
                    .collect(),
            }],
        }])
    }

    /// The log of what was kept, of the command `command`, written to
    /// `file` whole or not at all.
    ///
    /// # Errors
    ///
    /// The folder the command runs in that cannot be told, and what the
    /// file system said, naming the report.
    pub(crate) fn written(
        &self,
        (command, failure): (Command<'_>, Option<&str>),
        file: &Path,
    ) -> Result<(), Error> {
        let root = std::env::current_dir().context("telling the folder the command runs in")?;
        let bytes = self
            .log(command, &root, failure)
            .written()
            .context("writing the findings as SARIF")?;
        replace(
            file,
            Attributes::mode(0o644),
            Existing::Replaced,
            |mut new| std::io::Write::write_all(&mut new, &bytes),
        )
        .with_context(|| format!("writing the sarif report to {}", file.display()))
    }
}

/// A command whose findings are reported: its name, and what it was asked
/// to read, as given -- none where it read the folder it runs in.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Command<'a> {
    /// Its name: `validate`, `build`, `test`.
    pub(crate) name: &'static str,
    /// What it was asked to read: a configuration, a project, a machine's
    /// name.
    pub(crate) asked: Option<&'a Path>,
}

impl<'a> Command<'a> {
    /// The command `name`, asked to read `asked`.
    pub(crate) const fn new(name: &'static str, asked: Option<&'a Path>) -> Self {
        Self { name, asked }
    }

    /// The category of its report (SARIF §3.17.4): the command, and what it
    /// was asked, named as a result names its file from `root` -- a forge
    /// keeps one upload of each category, so that the reports of two
    /// machines, or of two projects, never take each other's place. The
    /// folder it runs in, asked or not, is named by none.
    fn category(self, root: &Path) -> String {
        let asked = self
            .asked
            .filter(|asked| {
                *asked != root
                    && asked
                        .components()
                        .any(|component| component != std::path::Component::CurDir)
            })
            .and_then(|asked| ArtifactLocation::of(asked, root).uri)
            .map_or_else(String::new, |asked| format!("{asked}/"));
        format!("atomos {}/{asked}", self.name)
    }
}

/// `run`, its findings kept -- on every run, for all that says them again
/// ([`crate::findings`]) -- and written where `file` asks for them once it
/// ended: whether it held or not, and whole -- a run that failed after it
/// judged every machine it read, otherwise than at what it found, said to
/// have failed, and why. A run that failed before writes nothing, and says
/// so: what it found is not whole, and a forge would close every finding it
/// left out. Its own result is the command's, and the report's failure
/// where it held, said through `output` where it did not.
///
/// # Errors
///
/// `run`'s, and a report that cannot be written.
pub(crate) fn reported<T>(
    (command, file, output): (Command<'_>, Option<&Path>, &atomos_output::Output),
    run: impl FnOnce(&Findings) -> Result<T, Error>,
) -> Result<T, Error> {
    let findings = Findings::default();
    let ran = run(&findings);
    let Some(file) = file else {
        return ran;
    };
    let failure = match &ran {
        Err(error) if !findings.refused(error) => {
            if !findings.whole() {
                output.note(&format!(
                    "no report of the findings was written to {}: the command ended before it \
                     judged every machine it read",
                    file.display()
                ));
                return ran;
            }
            Some(atomos_error::said(error.as_ref()))
        }
        _ => None,
    };
    let written = findings.written((command, failure.as_deref()), file);
    match (ran, written) {
        (ran, Ok(())) => ran,
        (Ok(_), Err(unwritten)) => Err(unwritten),
        (Err(error), Err(unwritten)) => {
            output.error(&atomos_error::said(unwritten.as_ref()));
            Err(error)
        }
    }
}

/// SARIF's level of a finding of `kind` the command did not stop at: the
/// word the command labels it with ([`Kind::said`]).
pub(crate) fn level(kind: Kind) -> Level {
    // Every word a finding is said with is one of SARIF's levels: the
    // catalogue says so, and the levels' test holds it to that.
    [Level::Note, Level::Warning, Level::Error]
        .into_iter()
        .find(|level| level.word() == kind.said())
        .unwrap_or(Level::Error)
}

/// The rule `entry` is: its identifier, its title and, for a finding of
/// security, the tag GitHub's code scanning tells a security result by.
fn rule(entry: &Entry) -> ReportingDescriptor {
    let mut properties = PropertyBag::default();
    if entry.category == Category::Security {
        properties.tags.insert("security".to_owned());
    }
    ReportingDescriptor {
        id: entry.id.to_owned(),
        guid: None,
        short_description: Some(Message::text(entry.title)),
        help_uri: None,
        default_configuration: None,
        properties,
    }
}

/// `found` as SARIF's result, at `uri`, its rule's place among `entries`,
/// its other places named from `root`. Its identity is its file's, its
/// entry's and its subject's -- of an entry without subjects, the field
/// that raised it, else its words: what tells two findings of the entry in
/// one file apart.
fn result(
    found: &Found,
    uri: ArtifactLocation,
    entries: &[&'static Entry],
    root: &Path,
) -> Finding {
    let distinct = found
        .subject
        .as_deref()
        .or(found.field.as_deref())
        .unwrap_or(&found.text);
    let identity = atomos_hexadecimal::encode(atomos_cryptography::digest::framed(
        IDENTITY_DOMAIN,
        &[
            uri.uri.as_deref().unwrap_or_default().as_bytes(),
            found.entry.id.as_bytes(),
            distinct.as_bytes(),
        ],
    ));
    let location = sarif::Location {
        id: None,
        physical_location: Some(PhysicalLocation {
            artifact_location: Some(uri),
            region: Some(region(found.at)),
        }),
        logical_locations: found
            .field
            .iter()
            .map(|field| LogicalLocation {
                name: field.rsplit('.').next().map(str::to_owned),
                fully_qualified_name: Some(field.clone()),
                kind: Some("property".to_owned()),
            })
            .collect(),
        message: None,
    };
    let related = found
        .related
        .iter()
        .zip(1..)
        .map(|((file, at, note), id)| sarif::Location {
            id: Some(id),
            physical_location: Some(PhysicalLocation {
                artifact_location: Some(ArtifactLocation::of(file, root)),
                region: Some(region(*at)),
            }),
            logical_locations: Vec::new(),
            message: note.as_deref().map(Message::text),
        })
        .collect();
    let suppressions = match (&found.because, found.answerable) {
        (Some(because), true) => vec![Suppression {
            kind: SuppressionKind::External,
            status: Some(SuppressionStatus::Accepted),
            justification: Some(because.clone()),
        }],
        _ => Vec::new(),
    };
    let mut properties = PropertyBag::default();
    if let Some(severity) = found.severity {
        properties
            .named
            .insert("severity".to_owned(), severity.to_string());
    }
    if let Some(subject) = &found.subject {
        properties
            .named
            .insert("subject".to_owned(), subject.clone());
    }
    Finding {
        rule_id: Some(found.entry.id.to_owned()),
        rule_index: entries
            .iter()
            .position(|entry| entry.id == found.entry.id)
            .and_then(|index| i64::try_from(index).ok()),
        rule: None,
        kind: None,
        level: Some(found.level()),
        message: Message::text(&found.text),
        locations: vec![location],
        related_locations: related,
        partial_fingerprints: std::iter::once((IDENTITY.to_owned(), identity)).collect(),
        suppressions: Some(suppressions),
        baseline_state: None,
        properties,
    }
}

/// The region of a finding at `at`: its line and column, or its file's
/// first line where it has none.
fn region(at: Option<Location>) -> Region {
    Region {
        start_line: Some(at.map_or(1, |at| at.line)),
        start_column: at.map(|at| at.column),
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_catalogue::{Kind, Severity};
    use atomos_config::error::Location;
    use atomos_config::warnings::{
        CLIENTS_ISOLATED_ON_A_WIRE, CLIENTS_NOT_ISOLATED, NOT_KEPT, Said, Stop, Stopped, Warning,
    };
    use atomos_security_documents::sarif::{
        Finding, Level, Log, SOURCE_ROOT, SuppressionKind, SuppressionStatus,
    };

    use super::{Findings, IDENTITY, level};
    use crate::findings::Files;

    /// The folder every test's command ran in.
    const ROOT: &str = "/work/site";

    /// `atomos build`, of the folder it runs in.
    fn building() -> super::Command<'static> {
        super::Command {
            name: "build",
            asked: None,
        }
    }

    /// The files of a machine `gw` of a project, none of whose values is
    /// taken from the project.
    fn files() -> Files {
        Files {
            machine: PathBuf::from("/work/site/machines/gw.atomos.yaml"),
            project: Some(PathBuf::from("/work/site/project.atomos.yaml")),
            from_the_project: Vec::new(),
        }
    }

    /// A held finding about the network `network`, raised at `line` and
    /// `column` by `field`, weighed `severity`.
    fn held(network: &str, (line, column): (u64, u64), severity: Severity) -> Warning {
        Warning::held(
            &CLIENTS_NOT_ISOLATED,
            format!("isolation: none on {network}"),
            format!("{network}'s clients reach each other"),
        )
        .of(network)
        .at("networks.isolation", Location { line, column })
        .weighed(severity)
    }

    /// `warning`, said, answered by `because` where given.
    fn said(warning: Warning, because: Option<&str>) -> Said {
        Said {
            warning,
            because: because.map(str::to_owned),
            lapsed: None,
        }
    }

    /// The one run's results of what `findings` kept, written from
    /// [`ROOT`].
    fn results(findings: &Findings) -> Vec<Finding> {
        let log = findings.log(building(), Path::new(ROOT), None);
        assert_eq!(log.runs.len(), 1);
        log.runs[0].results.clone().expect("a list of results")
    }

    /// Where `result` is shown: its file, line and column.
    fn shown(result: &Finding) -> (String, u64, Option<u64>) {
        assert_eq!(result.locations.len(), 1, "one location: {result:?}");
        let physical = result.locations[0]
            .physical_location
            .as_ref()
            .expect("a file");
        let artifact = physical.artifact_location.as_ref().expect("its URI");
        let region = physical.region.expect("its region");
        (
            artifact.uri.clone().expect("a URI"),
            region.start_line.expect("a line"),
            region.start_column,
        )
    }

    mod levels {
        use super::{Kind, Level, level};

        /// Verifies: REQ-CLI-131. Technique: exhaustive. Oracle: specification.
        #[test]
        fn a_finding_is_levelled_with_the_word_the_command_labels_it_with() {
            // What decides it: decision 0154's labels -- `warning[...]` of a held and of an
            // operational finding, `note[...]` of information, `error[...]` of a refusal -- and
            // SARIF §3.27.10's levels of the same words.
            for (kind, said) in [
                (Kind::Held, Level::Warning),
                (Kind::Operational, Level::Warning),
                (Kind::Information, Level::Note),
                (Kind::Refused, Level::Error),
            ] {
                assert_eq!(level(kind), said, "{kind:?}");
                assert_eq!(kind.said(), said.word(), "{kind:?}");
            }
        }
    }

    mod places {
        use super::{
            Files, Findings, Location, NOT_KEPT, ROOT, SOURCE_ROOT, Severity, Warning, files, held,
            results, said, shown,
        };

        /// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
        #[test]
        fn each_finding_is_shown_at_the_line_and_column_that_raised_it() {
            // What decides it: the finding's own place, its `Spanned` position (roadmap M4.106:
            // every `startLine` equal to it), and SARIF §3.30.5 and §3.30.6, both counted from one;
            // §3.14.18: the columns counted as atomos counts them, in characters.
            let findings = Findings::default();
            findings.said(
                &files(),
                &[said(held("lan", (12, 7), Severity::High), None)],
            );
            let results = results(&findings);
            assert_eq!(
                shown(&results[0]),
                ("machines/gw.atomos.yaml".to_owned(), 12, Some(7))
            );
            let location = &results[0].locations[0];
            assert_eq!(
                location
                    .physical_location
                    .as_ref()
                    .and_then(|physical| physical.artifact_location.as_ref())
                    .and_then(|artifact| artifact.uri_base_id.as_deref()),
                Some(SOURCE_ROOT)
            );
            assert_eq!(
                location.logical_locations[0]
                    .fully_qualified_name
                    .as_deref(),
                Some("networks.isolation")
            );
            assert_eq!(
                location.logical_locations[0].name.as_deref(),
                Some("isolation")
            );
            let log = findings.log(super::building(), std::path::Path::new(ROOT), None);
            assert_eq!(
                log.runs[0].column_kind,
                Some(atomos_security_documents::sarif::ColumnKind::UnicodeCodePoints)
            );
            // §3.14.14: the base its URIs are relative to, the folder the
            // command ran in, a folder's URI ending in `/`.
            assert_eq!(
                log.runs[0].original_uri_base_ids[SOURCE_ROOT]
                    .uri
                    .as_deref(),
                Some("file:///work/site/")
            );
        }

        /// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
        #[test]
        fn a_value_the_machine_takes_from_its_project_is_shown_in_the_project_s_file() {
            // What decides it: the project's values by their places (`FromTheProject`), as every
            // command says which file a person edits.
            let at = Location {
                line: 30,
                column: 5,
            };
            let files = Files {
                from_the_project: vec![atomos_config::project::FromTheProject {
                    at,
                    field: "networks",
                    written: "sites.networks",
                }],
                ..files()
            };
            let findings = Findings::default();
            findings.said(
                &files,
                &[
                    said(held("lan", (30, 5), Severity::High), None),
                    said(held("wan", (8, 3), Severity::High), None),
                ],
            );
            let mut shown: Vec<(String, u64, Option<u64>)> =
                results(&findings).iter().map(shown).collect();
            shown.sort();
            assert_eq!(
                shown,
                [
                    ("machines/gw.atomos.yaml".to_owned(), 8, Some(3)),
                    ("project.atomos.yaml".to_owned(), 30, Some(5)),
                ]
            );
        }

        /// Verifies: REQ-CLI-131. Technique: boundary. Oracle: specification.
        #[test]
        fn a_finding_of_no_line_is_shown_at_its_file_s_first() {
            // What decides it: GitHub's ingestion rules -- a result's first location needs a
            // region's `startLine`.
            let findings = Findings::default();
            findings.said(
                &files(),
                &[said(
                    Warning::new(&NOT_KEPT, "the image was not kept"),
                    None,
                )],
            );
            assert_eq!(
                shown(&results(&findings)[0]),
                ("machines/gw.atomos.yaml".to_owned(), 1, None)
            );
        }
    }

    mod answers {
        use super::{
            Findings, Severity, SuppressionKind, SuppressionStatus, files, held, results, said,
        };

        /// Verifies: REQ-CLI-131. Technique: decision-table. Oracle: specification.
        #[test]
        fn an_acknowledged_finding_is_suppressed_with_its_reason() {
            // What decides it: decision 0281, R9 (acknowledged ones as suppressions, kind
            // `external`, justification the reason) and SARIF §3.27.23 (an empty list: looked at,
            // not suppressed).
            let findings = Findings::default();
            findings.said(
                &files(),
                &[
                    said(
                        held("lan", (12, 7), Severity::High),
                        Some("a lab of one person"),
                    ),
                    said(held("wan", (20, 7), Severity::High), None),
                ],
            );
            let results = results(&findings);
            let answered = results
                .iter()
                .find(|result| {
                    result.message.text.as_deref() == Some("lan's clients reach each other")
                })
                .expect("lan's");
            let suppressions = answered.suppressions.as_ref().expect("looked at");
            assert_eq!(suppressions.len(), 1);
            assert_eq!(suppressions[0].kind, SuppressionKind::External);
            assert_eq!(suppressions[0].status, Some(SuppressionStatus::Accepted));
            assert_eq!(
                suppressions[0].justification.as_deref(),
                Some("a lab of one person")
            );
            let open = results
                .iter()
                .find(|result| {
                    result.message.text.as_deref() == Some("wan's clients reach each other")
                })
                .expect("wan's");
            assert_eq!(open.suppressions.as_deref(), Some(&[][..]));
        }

        /// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
        #[test]
        fn a_lapsed_acknowledgement_says_why_and_suppresses_nothing() {
            // What decides it: decision 0154 -- an acknowledgement whose facts changed answers the
            // finding no more, and the command says why.
            let findings = Findings::default();
            let mut lapsed = said(held("lan", (12, 7), Severity::High), None);
            lapsed.lapsed = Some(atomos_config::warnings::Lapsed {
                why: atomos_config::schema::acknowledge::Lapse::FactsChanged {
                    written: "a".repeat(64),
                    now: "b".repeat(64),
                },
                written: atomos_yaml::read(&format!(
                    "warning: clients-not-isolated\nsubject: lan\ndigest: {}\nbecause: a lab \
                     of its own\n",
                    "a".repeat(64)
                ))
                .expect("an acknowledgement"),
            });
            findings.said(&files(), &[lapsed]);
            let result = &results(&findings)[0];
            assert!(
                result
                    .message
                    .text
                    .as_deref()
                    .is_some_and(|text| text.contains("Its acknowledgement answers it no more")),
                "{result:?}"
            );
            assert_eq!(result.suppressions.as_deref(), Some(&[][..]));
        }
    }

    mod identity {
        use super::{Findings, IDENTITY, Severity, files, held, results, said};

        /// The identity the finding `warning` is written with.
        fn identity_of(warning: super::Warning) -> String {
            let findings = Findings::default();
            findings.said(&files(), &[said(warning, None)]);
            results(&findings)[0].partial_fingerprints[IDENTITY].clone()
        }

        /// Verifies: REQ-CLI-131. Technique: metamorphic. Oracle: relation.
        #[test]
        fn a_finding_keeps_its_identity_when_its_line_or_words_change() {
            // What decides it: decision 0281, R7 -- the finding's identity is its subject's, what
            // an acknowledgement answers, the same for SARIF's fingerprint; SARIF §3.27.17's
            // versioned name.
            let first = identity_of(held("lan", (12, 7), Severity::High));
            let mut moved = held("lan", (40, 3), Severity::Medium);
            moved.text = "reworded".to_owned();
            assert_eq!(identity_of(moved), first);
            assert_ne!(identity_of(held("wan", (12, 7), Severity::High)), first);
            assert_eq!(first.len(), 64);
            assert!(IDENTITY.ends_with("/v1"));
        }

        /// Verifies: REQ-CLI-131. Technique: partition. Oracle: relation.
        #[test]
        fn findings_of_no_subject_are_told_apart_by_their_field() {
            // What decides it: decision 0281, R7 -- two findings of one entry in one file are two
            // results, one each; of no subject, the field that raised it tells them apart, its line
            // never.
            let at = |field: &str, line| {
                super::Warning::new(&super::NOT_KEPT, "not kept")
                    .at(field, super::Location { line, column: 1 })
            };
            let first = identity_of(at("retention", 3));
            assert_eq!(identity_of(at("retention", 9)), first);
            assert_ne!(identity_of(at("pools", 3)), first);
        }

        /// Verifies: REQ-CLI-131. Technique: partition. Oracle: relation.
        #[test]
        fn findings_of_neither_subject_nor_field_are_told_apart_by_their_words() {
            // What decides it: the module's account of the identity -- of a finding with neither
            // a subject nor a field that raised it, its words are all that tells two apart.
            let found = |text: &str| super::Warning::new(&super::NOT_KEPT, text);
            let first = identity_of(found("the cache was not kept"));
            assert_eq!(identity_of(found("the cache was not kept")), first);
            assert_ne!(identity_of(found("the store was not kept")), first);
        }
    }

    mod order {
        use super::{
            CLIENTS_ISOLATED_ON_A_WIRE, Findings, Level, Location, NOT_KEPT, Severity, Warning,
            files, held, results, said,
        };

        /// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
        #[test]
        fn the_most_severe_are_written_first_and_each_once() {
            // What decides it: GitHub's ingestion rules -- the first 5,000 results of a run are
            // kept -- and Q-617's one finding per root cause: a finding of the project's lines,
            // raised by every machine, is one.
            let findings = Findings::default();
            let operational = Warning::new(&CLIENTS_ISOLATED_ON_A_WIRE, "lan on a wire")
                .at("networks", Location { line: 3, column: 1 });
            findings.said(
                &files(),
                &[
                    said(Warning::new(&NOT_KEPT, "not kept"), None),
                    said(held("lan", (12, 7), Severity::Medium), None),
                    said(operational, None),
                    said(held("wan", (20, 7), Severity::Critical), None),
                    said(held("lan", (12, 7), Severity::Medium), None),
                ],
            );
            let results = results(&findings);
            let order: Vec<(Option<Level>, Option<&str>)> = results
                .iter()
                .map(|result| {
                    (
                        result.level,
                        result.properties.named.get("severity").map(String::as_str),
                    )
                })
                .collect();
            assert_eq!(
                order,
                [
                    (Some(Level::Warning), Some("critical")),
                    (Some(Level::Warning), Some("medium")),
                    (Some(Level::Warning), None),
                    (Some(Level::Note), None),
                ]
            );
        }

        /// Verifies: REQ-CLI-131. Technique: boundary. Oracle: specification.
        #[test]
        fn the_most_severe_finding_is_among_the_first_five_thousand() {
            // What decides it: GitHub's ingestion rules -- of a run's results the first 5,000 are
            // kept -- so a finding said last, the most severe, is written within them.
            let findings = Findings::default();
            let notes: Vec<super::Said> = (1..=5_000)
                .map(|line| {
                    said(
                        Warning::new(&NOT_KEPT, format!("not kept {line}"))
                            .at("retention", Location { line, column: 1 }),
                        None,
                    )
                })
                .collect();
            findings.said(&files(), &notes);
            findings.said(
                &files(),
                &[said(held("lan", (12, 7), Severity::Critical), None)],
            );
            let results = results(&findings);
            assert_eq!(results.len(), 5_001);
            assert_eq!(results[0].level, Some(Level::Warning));
            assert!(
                results[1..]
                    .iter()
                    .all(|result| result.level == Some(Level::Note))
            );
        }
    }

    mod refusals {
        use std::path::PathBuf;

        use super::{
            Findings, Level, Location, Severity, Stop, Stopped, files, held, results, said, shown,
        };

        /// A stop of the finding `warning`, raised in the project's file
        /// where `in_the_project`.
        fn stop(warning: super::Warning, in_the_project: bool) -> atomos_config::error::Error {
            atomos_config::warnings::Unacknowledged {
                files: vec![Stopped {
                    path: "machines/gw.atomos.yaml".to_owned(),
                    in_the_project,
                    stops: vec![Stop {
                        warning,
                        in_the_project,
                        lapsed: None,
                    }],
                    listed: None,
                }],
            }
            .at()
        }

        /// The one result of the rule `rule` among `results`.
        fn of_rule<'a>(results: &'a [super::Finding], rule: &str) -> &'a super::Finding {
            let mut of: Vec<&super::Finding> = results
                .iter()
                .filter(|result| result.rule_id.as_deref() == Some(rule))
                .collect();
            assert_eq!(of.len(), 1, "{results:?}");
            of.remove(0)
        }

        /// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
        #[test]
        fn a_need_no_machine_meets_is_a_refusal_of_the_project_said_beside_the_run() {
            // What decides it: decision 0154 and Q-464 -- a need of a module no machine of the
            // project meets refuses the project, as a finding it stopped at refuses it: the run
            // judged and ended as asked (SARIF §3.20.14), the need at no line and of no entry of
            // the catalogue, so said as an error beside the run (§3.20.21).
            use atomos_modulekit::module::ModuleId;
            let unmet =
                atomos_modulekit::registry::Unmet(vec![atomos_modulekit::registry::Unplaced {
                    machine: "gw".to_owned(),
                    module: ModuleId::new("dashboard"),
                    needs: ModuleId::new("store"),
                    best: "gw".to_owned(),
                    brings: vec![ModuleId::new("store")],
                }]);
            let words = unmet.0[0].to_string();
            let error = anyhow::Error::from(unmet).context("judging the project's needs");
            let findings = Findings::default();
            findings.said(
                &files(),
                &[said(held("lan", (12, 7), Severity::High), Some("a lab"))],
            );
            assert!(findings.refused(&error));
            let log = findings.log(super::building(), std::path::Path::new(super::ROOT), None);
            let invocation = &log.runs[0].invocations[0];
            assert!(invocation.execution_successful);
            assert_eq!(
                invocation
                    .tool_execution_notifications
                    .iter()
                    .map(|notification| (notification.message.text.as_deref(), notification.level))
                    .collect::<Vec<_>>(),
                [(Some(words.as_str()), Some(Level::Error))]
            );
            assert_eq!(log.runs[0].results.as_ref().map(Vec::len), Some(1));
            assert!(!Findings::default().refused(&anyhow::anyhow!("the disk is full")));
        }

        /// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
        #[test]
        fn a_refusal_and_a_stop_are_errors_at_their_lines() {
            // What decides it: decision 0154 -- a refusal is an error at its line, a held finding
            // nobody acknowledged stops the command at its own, an error of its command; an error
            // of anything else is at no line, and no finding.
            let findings = Findings::default();
            findings.located(&[]);
            let parse = atomos_config::error::Error::Parse {
                path: "machines/gw.atomos.yaml".to_owned(),
                location: Some(Location { line: 4, column: 9 }),
                field: "hostname".into(),
                message: "a hostname is one label".to_owned(),
                help: None,
                withheld: false,
            };
            assert!(findings.refused(&anyhow::Error::from(parse).context("reading gw")));
            let stopped = stop(held("lan", (12, 7), Severity::High), false);
            assert!(findings.refused(&anyhow::Error::from(stopped)));
            assert!(!findings.refused(&anyhow::anyhow!("the disk is full")));
            let results = results(&findings);
            assert_eq!(results.len(), 2, "{results:?}");
            let refused = of_rule(&results, "schema-mismatch");
            assert_eq!(refused.level, Some(Level::Error));
            assert_eq!(
                shown(refused),
                ("machines/gw.atomos.yaml".to_owned(), 4, Some(9))
            );
            let stopped = of_rule(&results, "clients-not-isolated");
            assert_eq!(stopped.level, Some(Level::Error));
            assert_eq!(
                shown(stopped),
                ("machines/gw.atomos.yaml".to_owned(), 12, Some(7))
            );
        }

        /// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
        #[test]
        fn a_stop_of_a_build_s_tree_is_written_once_where_it_was_said_too() {
            // What decides it: decision 0154 -- the build stops at a finding of its tree as
            // validate does at one of the configuration; Q-617's one finding per root cause: said
            // and then stopped at, it is one result, the more severe.
            let findings = Findings::default();
            findings.said(
                &files(),
                &[said(held("lan", (12, 7), Severity::High), None)],
            );
            let build = atomos_engine::build::Error::Held(Box::new(stop(
                held("lan", (12, 7), Severity::High),
                false,
            )));
            assert!(findings.refused(&anyhow::Error::from(build).context("building gw")));
            let results = results(&findings);
            assert_eq!(results.len(), 1, "{results:?}");
            assert_eq!(results[0].level, Some(Level::Error));
        }

        /// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
        #[test]
        fn a_stop_raised_in_the_project_s_file_is_shown_there() {
            // What decides it: decision 0154 -- a finding of a value the project writes is shown in
            // the file a person edits.
            let findings = Findings::default();
            *findings.project.lock().expect("unpoisoned") =
                Some(PathBuf::from("/work/site/project.atomos.yaml"));
            let held = held("lan", (30, 5), Severity::High);
            assert!(findings.refused(&anyhow::Error::from(stop(held, true))));
            assert_eq!(
                shown(&results(&findings)[0]),
                ("project.atomos.yaml".to_owned(), 30, Some(5))
            );
        }

        /// Verifies: REQ-CLI-131. Technique: boundary. Oracle: specification.
        #[test]
        fn a_choice_not_written_is_shown_at_the_line_it_goes_after() {
            // What decides it: decision 0154 -- a choice not written says where it goes; GitHub's
            // ingestion rules -- a result needs a line, counted from one, also of an empty file.
            let missing = |after| atomos_config::choices::Missing {
                path: "machines/gw.atomos.yaml".to_owned(),
                field: "keyboard".to_owned(),
                after,
                replaces: None,
                text: "keyboard: us".to_owned(),
                recommended: Some("us".to_owned()),
                why: "the console's".to_owned(),
                command: "atomos choose".to_owned(),
                fill: atomos_config::choices::Fill::Keyboard(0, "us".to_owned()),
            };
            let findings = Findings::default();
            let unwritten = atomos_config::error::Error::Unwritten(Box::new(
                atomos_config::choices::Unwritten {
                    missing: vec![missing(20), missing(0)],
                },
            ));
            assert!(findings.refused(&anyhow::Error::from(unwritten)));
            let mut shown: Vec<(String, u64, Option<u64>)> =
                results(&findings).iter().map(shown).collect();
            shown.sort();
            assert_eq!(
                shown,
                [
                    ("machines/gw.atomos.yaml".to_owned(), 1, Some(1)),
                    ("machines/gw.atomos.yaml".to_owned(), 20, Some(1)),
                ]
            );
            assert!(
                results(&findings).iter().all(|result| result
                    .message
                    .text
                    .as_deref()
                    .is_some_and(|text| text.contains("gw.atomos.yaml, "))),
                "the words of where it goes"
            );
        }

        /// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
        #[test]
        fn each_of_several_refusals_is_written_with_the_places_it_is_between() {
            // What decides it: decision 0154 -- several refusals are each a diagnostic of their
            // own, a contradiction shown with the other places it is between; SARIF §3.27.22 and
            // §3.28.2: those places are related locations, each with an identifier and its note.
            let anchor = |line, field: &str| atomos_config::error::Anchor {
                file: None,
                location: Location { line, column: 3 },
                field: field.to_owned(),
                note: format!("{field} here"),
            };
            let contradiction = atomos_config::error::Contradiction {
                path: "machines/gw.atomos.yaml".to_owned(),
                problem: "a network is both bridged and routed".to_owned(),
                primary: anchor(7, "networks.bridge"),
                related: vec![anchor(15, "networks.route")],
                remedy: "keep one".to_owned(),
            };
            let parse = atomos_config::error::Error::Parse {
                path: "machines/gw.atomos.yaml".to_owned(),
                location: Some(Location { line: 2, column: 1 }),
                field: "hostname".into(),
                message: "a hostname is one label".to_owned(),
                help: None,
                withheld: false,
            };
            let findings = Findings::default();
            let refusals = atomos_config::error::Error::Refusals(vec![
                atomos_config::error::Error::Contradiction(Box::new(contradiction)),
                parse,
            ]);
            assert!(findings.refused(&anyhow::Error::from(refusals)));
            let results = results(&findings);
            assert_eq!(results.len(), 2, "{results:?}");
            let contradicted = of_rule(&results, "contradiction");
            assert_eq!(
                shown(contradicted),
                ("machines/gw.atomos.yaml".to_owned(), 7, Some(3))
            );
            let related = &contradicted.related_locations;
            assert_eq!(related.len(), 1, "{related:?}");
            assert_eq!(related[0].id, Some(1));
            assert_eq!(
                related[0]
                    .message
                    .as_ref()
                    .and_then(|note| note.text.as_deref()),
                Some("networks.route: networks.route here")
            );
            let region = related[0]
                .physical_location
                .as_ref()
                .and_then(|physical| physical.region)
                .expect("its region");
            assert_eq!(
                (region.start_line, region.start_column),
                (Some(15), Some(3))
            );
            assert_eq!(
                of_rule(&results, "schema-mismatch").level,
                Some(Level::Error)
            );
        }

        /// Verifies: REQ-CLI-131 -- what a build that ran through said is
        /// kept where its command keeps the run's findings, and the machine
        /// counted judged; a command that keeps none keeps nothing of it.
        /// Technique: partition -- kept or not. Oracle: decision 0281, R9.
        #[test]
        fn what_a_build_that_ran_through_said_is_kept_and_its_machine_judged() {
            let findings = Findings::default();
            *findings.read.lock().expect("unpoisoned") = Some(1);
            let finding = || said(held("wan", (20, 7), Severity::High), None);
            crate::findings::built(None, &files(), &[finding()]);
            assert!(!findings.whole());
            crate::findings::built(Some(&findings), &files(), &[finding()]);
            assert!(findings.whole());
            assert_eq!(results(&findings).len(), 1);
        }

        /// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
        #[test]
        fn what_is_stopped_at_said_and_told_is_kept_once_each() {
            // What decides it: decision 0281, R9 -- the report holds what the command said,
            // each once -- and simpler-r61's one collection of a run's findings, which the
            // report reads as the rest of the command does.
            let refused = anyhow::Error::from(stop(held("lan", (12, 7), Severity::High), false));
            let finding = said(held("wan", (20, 7), Severity::High), None);
            let information = super::Warning::new(&super::NOT_KEPT, "not kept");
            let findings = Findings::default();
            findings.located(&[]);
            assert!(findings.refused(&refused));
            findings.said(&files(), &[finding]);
            findings.told(&files(), &information);
            assert_eq!(results(&findings).len(), 3);
        }

        /// Verifies: REQ-CLI-131 -- the block that acknowledges the
        /// project's file and the report read one collection of the run's
        /// findings: two machines stopped at the same finding of the
        /// project's file give the block one item and the report one result,
        /// of the same finding at the same line. Technique: equivalence.
        /// Oracle: the finding as it was stopped at.
        #[test]
        fn the_project_s_block_and_the_report_read_one_collection() {
            // What decides it: simpler-r61 -- one type of a run's findings, which the per-file
            // acknowledgement and SARIF both read -- and S-ACK-7, one item for each finding
            // across every machine the run judged.
            let findings = Findings::default();
            // None before it read the machines of a project.
            assert_eq!(findings.stopped_in_the_project().len(), 0);
            *findings.project.lock().expect("unpoisoned") =
                Some(PathBuf::from("/work/site/project.atomos.yaml"));
            let held = held("lan", (30, 5), Severity::High);
            for _machine in 0..2 {
                assert!(findings.refused(&anyhow::Error::from(stop(held.clone(), true))));
            }
            let stops = findings.stopped_in_the_project();
            let named: Vec<_> = stops.iter().map(Stop::named).collect();
            assert_eq!(
                named,
                [(
                    "clients-not-isolated",
                    Some("lan"),
                    Some(held.digest().expect("a held finding's"))
                )]
            );
            let results = results(&findings);
            assert_eq!(results.len(), 1, "{results:?}");
            assert_eq!(
                shown(&results[0]),
                ("project.atomos.yaml".to_owned(), 30, Some(5))
            );
            let block = Stopped {
                path: "project.atomos.yaml".to_owned(),
                in_the_project: true,
                stops,
                listed: None,
            }
            .block();
            let item: String = held
                .acknowledgement_item(atomos_config::warnings::BECAUSE_PROPOSED, None)
                .lines()
                .flat_map(|line| ["  ", line, "\n"])
                .collect();
            assert_eq!(block, format!("acknowledge:\n{item}"));
        }

        /// Verifies: REQ-CLI-131. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_run_that_failed_after_it_judged_keeps_its_results_and_says_why() {
            // What decides it: SARIF §3.14.23 -- an empty list of results says nothing was found,
            // so a run that judged lists all it found -- and §3.20.14/§3.20.21: whether the run
            // ended as asked, and why not.
            let findings = Findings::default();
            findings.said(
                &files(),
                &[said(held("lan", (12, 7), Severity::High), None)],
            );
            let path = std::path::Path::new(super::ROOT);
            let failed = findings.log(super::building(), path, Some("the disk is full"));
            assert_eq!(failed.runs[0].results.as_ref().map(Vec::len), Some(1));
            let invocation = &failed.runs[0].invocations[0];
            assert!(!invocation.execution_successful);
            assert_eq!(
                invocation.tool_execution_notifications[0]
                    .message
                    .text
                    .as_deref(),
                Some("the disk is full")
            );
            let ended = findings.log(super::building(), path, None);
            assert_eq!(ended.runs[0].results.as_ref().map(Vec::len), Some(1));
            assert!(ended.runs[0].invocations[0].execution_successful);
            assert_eq!(
                ended.runs[0].invocations[0].tool_execution_notifications,
                []
            );
        }

        /// Verifies: REQ-CLI-131. Technique: equivalence-partitioning. Oracle: specification.
        #[test]
        fn a_report_s_category_names_the_command_and_what_it_was_asked() {
            // What decides it: SARIF §3.17.4 and GitHub's ingestion -- one upload is kept for each
            // category, so the reports of two machines, or two projects, name each its own; the
            // folder the command runs in names none.
            let root = std::path::Path::new(super::ROOT);
            let category = |name, asked: Option<&str>| {
                super::super::Command {
                    name,
                    asked: asked.map(std::path::Path::new),
                }
                .category(root)
            };
            let asked = [
                category("build", Some("gw.yaml")),
                category("build", Some("./site/lan gw.yaml")),
                category("build", Some(&format!("{}/office", super::ROOT))),
                category("test", Some("gw.yaml")),
                category("validate", None),
                category("validate", Some(".")),
                category("validate", Some(super::ROOT)),
            ];
            assert_eq!(
                asked,
                [
                    "atomos build/gw.yaml/",
                    "atomos build/site/lan%20gw.yaml/",
                    "atomos build/office/",
                    "atomos test/gw.yaml/",
                    "atomos validate/",
                    "atomos validate/",
                    "atomos validate/",
                ]
            );
            let findings = Findings::default();
            let log = findings.log(
                super::super::Command {
                    name: "build",
                    asked: Some(std::path::Path::new("gw.yaml")),
                },
                root,
                None,
            );
            assert_eq!(
                log.runs[0]
                    .automation_details
                    .as_ref()
                    .and_then(|details| details.id.as_deref()),
                Some("atomos build/gw.yaml/")
            );
        }
    }

    mod reports {
        use super::{Severity, files, held, said};

        /// A folder of the test's own.
        fn folder() -> tempfile::TempDir {
            tempfile::Builder::new()
                .prefix("atomos-sarif-")
                .tempdir()
                .expect("a directory of the test's own")
        }

        /// The log written to `file`, as JSON.
        fn log_at(file: &std::path::Path) -> atomos_json::Value {
            atomos_json::from_slice(&std::fs::read(file).expect("written")).expect("JSON")
        }

        /// Verifies: REQ-CLI-131. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_report_is_written_whether_the_command_held_or_failed_after_it_judged() {
            // What decides it: decision 0281, R9 -- the report is written whether the
            // configuration holds or not -- and SARIF §3.14.23 and §3.20.14: a run that failed
            // otherwise than at what it found, after it judged every machine it read, lists what
            // it found and says it failed. No report asked for, none is written and the run is
            // as it is.
            let output = atomos_output::Output::new(false);
            let at = folder();
            let file = at.path().join("findings.sarif");
            let ended =
                super::super::reported((super::building(), Some(&file), &output), |findings| {
                    findings.said(
                        &files(),
                        &[said(held("lan", (12, 7), Severity::High), None)],
                    );
                    Ok(7)
                });
            assert_eq!(ended.expect("held"), 7);
            let log = log_at(&file);
            assert_eq!(
                log["runs"][0]["invocations"][0]["executionSuccessful"],
                true
            );
            assert_eq!(log["runs"][0]["results"].as_array().map(Vec::len), Some(1));
            // Two machines read, and both built -- each finding said -- before the test of them
            // failed.
            let failed =
                super::super::reported((super::building(), Some(&file), &output), |findings| {
                    *findings.read.lock().expect("unpoisoned") = Some(2);
                    findings.said(
                        &files(),
                        &[said(held("wan", (20, 7), Severity::High), None)],
                    );
                    findings.judged();
                    findings.judged();
                    Err::<(), _>(anyhow::anyhow!("the disk is full"))
                });
            let why = atomos_error::said(failed.expect_err("failed").as_ref());
            assert_eq!(why, "the disk is full");
            let log = log_at(&file);
            let invocation = &log["runs"][0]["invocations"][0];
            assert_eq!(invocation["executionSuccessful"], false);
            assert_eq!(
                invocation["toolExecutionNotifications"][0]["message"]["text"],
                "the disk is full"
            );
            assert_eq!(log["runs"][0]["results"].as_array().map(Vec::len), Some(1));
            // Validated: every finding of the machines and the project said, and what kept the
            // project from being judged said after.
            let unmet =
                super::super::reported((super::building(), Some(&file), &output), |findings| {
                    findings.said_all();
                    Err::<(), _>(anyhow::anyhow!("no machine serves the zone"))
                });
            assert!(unmet.is_err());
            assert_eq!(
                log_at(&file)["runs"][0]["invocations"][0]["executionSuccessful"],
                false
            );
            // No report asked for: the run keeps its findings all the same, for
            // what it says of them, and no file is written.
            let mut kept = 0;
            let alone = super::super::reported((super::building(), None, &output), |findings| {
                findings.said(
                    &files(),
                    &[said(held("lan", (12, 7), Severity::High), None)],
                );
                kept = findings.kept().len();
                Ok(())
            });
            assert!(alone.is_ok());
            assert_eq!(kept, 1);
        }

        /// Verifies: REQ-CLI-131. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_run_that_failed_before_it_judged_writes_no_report_and_says_so() {
            // What decides it: decision 0281, R9 as the coordinator settled it on 2026-12-29 -- a
            // run that failed before it judged every machine it read has not found all there is:
            // no file is written, an earlier one is left as it is, and the command says that no
            // report was written.
            let (output, kept) = atomos_output::Output::kept(false);
            let at = folder();
            let file = at.path().join("findings.sarif");
            let failed =
                super::super::reported((super::building(), Some(&file), &output), |findings| {
                    *findings.read.lock().expect("unpoisoned") = Some(2);
                    findings.said(
                        &files(),
                        &[said(held("lan", (12, 7), Severity::High), None)],
                    );
                    findings.judged();
                    Err::<(), _>(anyhow::anyhow!("the disk is full"))
                });
            let why = atomos_error::said(failed.expect_err("failed").as_ref());
            assert_eq!(why, "the disk is full");
            assert!(!file.exists(), "no report written");
            let said = kept.status();
            assert!(
                said.contains(&format!(
                    "no report of the findings was written to {}",
                    file.display()
                )),
                "{said}"
            );
            std::fs::write(&file, b"earlier").expect("an earlier report");
            let unread = super::super::reported((super::building(), Some(&file), &output), |_| {
                Err::<(), _>(anyhow::anyhow!("the project does not read"))
            });
            assert!(unread.is_err());
            assert_eq!(std::fs::read(&file).expect("kept"), b"earlier");
        }

        /// Verifies: REQ-CLI-131. Technique: fault-injection. Oracle: specification.
        #[test]
        fn a_report_that_cannot_be_written_fails_the_command_and_hides_no_error() {
            // What decides it: decision 0281, R9 -- a report asked for and not written is the
            // command's failure where it held; where it failed already, its own error stays the
            // one returned.
            let output = atomos_output::Output::new(false);
            let at = folder();
            let nowhere = at.path().join("no folder").join("findings.sarif");
            let unwritten =
                super::super::reported((super::building(), Some(&nowhere), &output), |_| Ok(()));
            let why = atomos_error::said(unwritten.expect_err("unwritten").as_ref());
            assert!(why.contains("findings.sarif"), "names the report: {why}");
            let failed =
                super::super::reported((super::building(), Some(&nowhere), &output), |findings| {
                    findings.said_all();
                    Err::<(), _>(anyhow::anyhow!("the disk is full"))
                });
            let why = atomos_error::said(failed.expect_err("failed").as_ref());
            assert_eq!(why, "the disk is full");
        }
    }

    mod read_back {
        use super::{Findings, Log, Severity, files, held, said};

        /// Verifies: REQ-CLI-131. Technique: metamorphic. Oracle: relation.
        #[test]
        fn what_a_command_writes_reads_as_sarif_by_the_one_reader() {
            // What decides it: the reader of SARIF 2.1.0 (decision 0281, R2) -- every result atomos
            // writes is a failure of its rule, open; each rule named by its place agrees with its
            // identifier (§3.27.6).
            let findings = Findings::default();
            findings.said(
                &files(),
                &[
                    said(held("lan", (12, 7), Severity::High), None),
                    said(held("wan", (20, 7), Severity::High), Some("a lab")),
                ],
            );
            let written: Log =
                findings.log(super::building(), std::path::Path::new(super::ROOT), None);
            let bytes = written.written().expect("written");
            let read = atomos_security_documents::sarif::read(&bytes).expect("read");
            assert_eq!(read.runs[0].tool, "atomos");
            assert_eq!(
                read.runs[0]
                    .open
                    .get(&Some("clients-not-isolated".to_owned())),
                Some(&2)
            );
            assert_eq!(read.runs[0].suppressed, 1);
            assert_eq!(
                written.runs[0]
                    .automation_details
                    .as_ref()
                    .and_then(|details| details.id.as_deref()),
                Some("atomos build/")
            );
            let rules = &written.runs[0].tool.driver.rules;
            assert_eq!(rules.len(), 1);
            assert!(rules[0].properties.tags.contains("security"));
        }
    }
}
