// SPDX-License-Identifier: Apache-2.0

//! SARIF 2.1.0, the Static Analysis Results Interchange Format of OASIS
//! (errata 01): the one form atomos writes its findings in for code
//! scanning, and the one it reads a project's own scanners' results from
//! (decision 0281, R2 and R9; roadmap M4.106, M4.107).
//!
//! **One form, written and read.** The types here follow the
//! specification's objects by their names -- a [`Log`] of [`Run`]s, each
//! of a [`Tool`] and its [`Finding`]s (SARIF's `result`, §3.27), each at
//! [`Location`]s -- for the members atomos writes or reads, and nothing
//! else: what `atomos validate`, `atomos build` and `atomos test` write is
//! built of them, and what a scanner hands over is read into them. Every
//! member they name is held to the specification when it is read, used or
//! not; every member they do not name passes, as an extension does.
//!
//! **No schema checker.** SARIF's schema is JSON Schema draft-04, which
//! the one checker of JSON Schema in atomos refuses by design (decision
//! 0119); the types are the writer, and the specification's normative
//! rules are held by tests of what they write (decision 0281, R9).
//!
//! **Read as a third party's** ([`read`]): bounded by its size ([`BYTES`])
//! and its entries ([`ENTRIES`]), counted over its bytes before anything of
//! it is built; each run said by its tool, the results it leaves open by
//! their rules, and the SHA-256 digests of the artefacts it analysed --
//! what holds it to the subject it is attached to (decision 0281, R3).
//! What a log suppresses itself lowers nothing: it is counted beside what
//! is open, never taken off it, since a project's acknowledgement is its
//! one `acknowledge:` block (decision 0276, CD-F4).

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::evidence::{Authorship, Digest, Format, Origin, Writer};

/// The version of SARIF written and read (§3.13.2).
pub const VERSION: &str = "2.1.0";

/// The schema a log written names (§3.13.3): OASIS's own of 2.1.0, as its
/// errata 01 publishes it.
pub const SCHEMA: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

/// The most a log read may be, in bytes: a scanner's results on a large
/// project are tens of megabytes.
pub const BYTES: usize = 64 << 20;

/// How many entries a log read may hold: every element of every array --
/// runs, rules, results, their locations and suppressions -- counted over
/// its bytes before anything of it is built. A result holds two to ten.
pub const ENTRIES: usize = 1 << 20;

/// The name of the hash a log names an artefact's SHA-256 by (§3.24.11:
/// IANA's textual name of the hash function).
const SHA256: &str = "sha-256";

/// A SARIF log: the top of every document (§3.13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Log {
    /// The schema it names, where it names one.
    #[serde(rename = "$schema", skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// The version of SARIF it is written in: [`VERSION`].
    pub version: String,
    /// Its runs, in order: none where it is null.
    #[serde(deserialize_with = "or_none")]
    pub runs: Vec<Run>,
}

/// One run of one tool (§3.14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Run {
    /// The tool that ran.
    pub tool: Tool,
    /// What it reported: an empty list where it found nothing, and none
    /// where it did not run to the end (§3.14.23).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub results: Option<Vec<Finding>>,
    /// How the columns of its regions are counted (§3.14.18).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column_kind: Option<ColumnKind>,
    /// What each base of its relative locations stands for (§3.14.14).
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub original_uri_base_ids: BTreeMap<String, ArtifactLocation>,
    /// What tells this run's kind from others' of the same tool
    /// (§3.14.13, §3.17): a forge keeps one set of results for each.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub automation_details: Option<AutomationDetails>,
    /// The artefacts it analysed, where it lists them (§3.14.15).
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        default,
        deserialize_with = "or_none"
    )]
    pub artifacts: Vec<Artifact>,
    /// How the tool ran: whether to its end, and what it says where not
    /// (§3.14.11).
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        default,
        deserialize_with = "or_none"
    )]
    pub invocations: Vec<Invocation>,
}

/// One run of a tool's program (§3.20).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Invocation {
    /// Whether it ran to its end: a program that stopped at what it found
    /// did; one that failed otherwise did not (§3.20.14).
    pub execution_successful: bool,
    /// What it says of how it ran, its failure among it (§3.20.21).
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        default,
        deserialize_with = "or_none"
    )]
    pub tool_execution_notifications: Vec<Notification>,
}

/// What a tool says of how it ran (§3.58).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notification {
    /// What it says.
    pub message: Message,
    /// How severe it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<Level>,
}

/// A tool (§3.18): its driver, the component that ran, and its
/// extensions, the components it ran with -- a query pack's rules, as
/// `CodeQL` writes them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tool {
    /// The component that ran.
    pub driver: ToolComponent,
    /// The components it ran with, each with rules of its own (§3.18.3).
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        default,
        deserialize_with = "or_none"
    )]
    pub extensions: Vec<ToolComponent>,
}

/// A tool's component (§3.19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolComponent {
    /// Its name.
    pub name: String,
    /// Its unique identity, a GUID (§3.19.6), by which a reference may name
    /// it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    /// Its version, in its own form.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Its version, as Semantic Versioning 2.0.0 writes one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic_version: Option<String>,
    /// Where it is described.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub information_uri: Option<String>,
    /// The rules its results are of.
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        default,
        deserialize_with = "or_none"
    )]
    pub rules: Vec<ReportingDescriptor>,
}

/// A rule (§3.49).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportingDescriptor {
    /// What it is named by: stable, never reused.
    pub id: String,
    /// Its unique identity, a GUID (§3.49.5), by which a reference may name
    /// it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    /// What it is, in a sentence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub short_description: Option<Message>,
    /// Where a person reads what it means and what to do.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help_uri: Option<String>,
    /// How it reports where a result says nothing of its own (§3.49.14).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_configuration: Option<ReportingConfiguration>,
    /// What else is said of it: its tags, and named properties.
    #[serde(skip_serializing_if = "PropertyBag::is_empty", default)]
    pub properties: PropertyBag,
}

/// How a rule reports by default (§3.50).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportingConfiguration {
    /// The level of its results that name none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<Level>,
}

/// A property bag (§3.8): its tags, and properties by name.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct PropertyBag {
    /// Words that classify what it is of (§3.8.2): unique.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub tags: BTreeSet<String>,
    /// Every other property written as a text, by its name: what atomos
    /// writes, and GitHub's `security-severity`; a property of another
    /// kind is passed over.
    #[serde(flatten)]
    pub named: BTreeMap<String, String>,
}

impl<'de> Deserialize<'de> for PropertyBag {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// A bag as a log writes it: tags, and properties of any kind.
        #[derive(Deserialize)]
        struct Written {
            /// Its tags.
            #[serde(default)]
            tags: BTreeSet<String>,
            /// Every other property.
            #[serde(flatten)]
            named: BTreeMap<String, atomos_json::Value>,
        }
        let written = Written::deserialize(deserializer)?;
        Ok(Self {
            tags: written.tags,
            named: written
                .named
                .into_iter()
                .filter_map(|(name, value)| match value {
                    atomos_json::Value::String(text) => Some((name, text)),
                    _ => None,
                })
                .collect(),
        })
    }
}

impl PropertyBag {
    /// Whether it says nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tags.is_empty() && self.named.is_empty()
    }
}

/// A text (§3.11, §3.12): what a result says, what a rule is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    /// It, in plain text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// The identifier of a text its tool's rule holds, in place of one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

impl Message {
    /// `text`, in plain text.
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            text: Some(text.into()),
            id: None,
        }
    }
}

/// One result of a run (§3.27): SARIF's `result`, what a tool found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// The rule it is of, by its identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// The rule it is of, by its place among its tool's rules: -1 where
    /// none is known (§3.27.6).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_index: Option<i64>,
    /// The rule it is of, by a reference (§3.27.7).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<RuleReference>,
    /// What it is: `fail` where it says nothing (§3.27.9).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<Kind>,
    /// How severe it is (§3.27.10).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<Level>,
    /// What it says.
    pub message: Message,
    /// Where it is: the first is where it is shown (§3.27.12).
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        default,
        deserialize_with = "or_none"
    )]
    pub locations: Vec<Location>,
    /// Other places it concerns (§3.27.22).
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        default,
        deserialize_with = "or_none"
    )]
    pub related_locations: Vec<Location>,
    /// What identifies it across runs, by named parts, each name ending in
    /// its version (§3.27.17).
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub partial_fingerprints: BTreeMap<String, String>,
    /// How it is answered: none where its suppressions were not looked
    /// at, an empty list where none answers it (§3.27.23).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppressions: Option<Vec<Suppression>>,
    /// Whether it was there in the baseline its run is compared with
    /// (§3.27.24).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_state: Option<BaselineState>,
    /// What else is said of it.
    #[serde(
        skip_serializing_if = "PropertyBag::is_empty",
        default,
        skip_deserializing
    )]
    pub properties: PropertyBag,
}

/// A reference to a rule (§3.52).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleReference {
    /// Its identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// The rule's GUID (§3.52.5).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    /// Its place among its component's rules: -1 where none is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<i64>,
    /// The component whose rules it is among: the driver where it names
    /// none (§3.52.6).
    #[serde(rename = "toolComponent", skip_serializing_if = "Option::is_none")]
    pub tool_component: Option<ComponentReference>,
}

/// A reference to a tool's component (§3.54): an extension by its place
/// among the tool's extensions, or a component by its GUID or its name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentReference {
    /// The component's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The component's GUID (§3.54.4).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    /// Its place among the tool's extensions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<i64>,
}

/// What a result is (§3.27.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    /// The rule was not evaluated: it does not apply.
    NotApplicable,
    /// The rule was evaluated, and nothing found.
    Pass,
    /// The rule was evaluated, and a problem found.
    Fail,
    /// The rule was evaluated, and a person is to judge what it found.
    Review,
    /// The rule was evaluated, and the tool could not tell whether it holds.
    Open,
    /// What it says is information, of no rule's judging.
    Informational,
}

/// How severe a result is (§3.27.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Level {
    /// Severity does not apply.
    None,
    /// A problem of little weight, or a remark.
    Note,
    /// A problem.
    Warning,
    /// A serious problem.
    Error,
}

impl Level {
    /// The word SARIF writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Note => "note",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

/// How the columns of a run's regions are counted (§3.14.18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ColumnKind {
    /// In UTF-16 code units.
    Utf16CodeUnits,
    /// In Unicode code points: characters, as atomos counts a line's.
    UnicodeCodePoints,
}

/// Whether a result was there in the baseline (§3.27.24).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BaselineState {
    /// It was not.
    New,
    /// It was, as it is.
    Unchanged,
    /// It was, and changed.
    Updated,
    /// It was, and is no longer.
    Absent,
}

/// A place (§3.28).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Location {
    /// What tells it from its result's other places, where it is referred
    /// to (§3.28.2): 0 and up.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    /// The file and the lines.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub physical_location: Option<PhysicalLocation>,
    /// What it is within its file's structure, by name (§3.33).
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        default,
        deserialize_with = "or_none"
    )]
    pub logical_locations: Vec<LogicalLocation>,
    /// What this place contributes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<Message>,
}

/// A file and the lines of it (§3.29).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhysicalLocation {
    /// The file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_location: Option<ArtifactLocation>,
    /// The lines.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<Region>,
}

/// Where a file is (§3.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactLocation {
    /// Its URI: relative to its base where it names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// The base a relative URI is resolved against.
    #[serde(rename = "uriBaseId", skip_serializing_if = "Option::is_none")]
    pub uri_base_id: Option<String>,
}

/// Lines and columns of a file (§3.30), each counted from one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Region {
    /// The first line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u64>,
    /// The first column of the first line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_column: Option<u64>,
}

/// A place within a file's structure, by name (§3.33).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogicalLocation {
    /// Its own name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Its name with every name above it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fully_qualified_name: Option<String>,
    /// What it is: one of the specification's kinds (§3.33.7), `property`
    /// for a member of a document of data.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// How a result is answered (§3.35).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suppression {
    /// Where it is written.
    pub kind: SuppressionKind,
    /// Whether it stands: `accepted` where it says nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<SuppressionStatus>,
    /// Why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub justification: Option<String>,
}

/// Where a suppression is written (§3.35.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SuppressionKind {
    /// In the analysed file itself.
    InSource,
    /// Elsewhere: for atomos, the configuration's `acknowledge:` block.
    External,
}

/// Whether a suppression stands (§3.35.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SuppressionStatus {
    /// It stands.
    Accepted,
    /// It waits for a person.
    UnderReview,
    /// It was turned down: the result stands.
    Rejected,
}

/// What tells a run's kind from others' of its tool (§3.17).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutomationDetails {
    /// `<category>/<run>`: what precedes the last slash is the category.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// An artefact a run analysed (§3.24).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    /// Its digests, by the names of their hash functions.
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub hashes: BTreeMap<String, String>,
}

/// A list SARIF lets a writer give as null, read as an empty one.
fn or_none<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

impl Log {
    /// A log of `runs`, naming [`SCHEMA`] and [`VERSION`].
    #[must_use]
    pub fn of(runs: Vec<Run>) -> Self {
        Self {
            schema: Some(SCHEMA.to_owned()),
            version: VERSION.to_owned(),
            runs,
        }
    }

    /// It, written: JSON, indented, ending in a line feed.
    ///
    /// # Errors
    ///
    /// What the writer of JSON refuses, which nothing of a log is.
    pub fn written(&self) -> Result<Vec<u8>, atomos_json::Error> {
        let mut bytes = atomos_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

/// The base a relative location of a log atomos writes is resolved
/// against (§3.4.4): the folder the command ran in, which a forge's code
/// scanning takes as its repository's root.
pub const SOURCE_ROOT: &str = "%SRCROOT%";

/// GitHub's property of a rule weighing its results on CVSS's scale: a
/// rule that says it bears on security.
pub const SECURITY_SEVERITY: &str = "security-severity";

/// The tags of a rule whose results bear on security or correctness
/// (decision 0154).
const BEARING: [&str; 2] = ["security", "correctness"];

impl ArtifactLocation {
    /// The file at `path`, as a command that ran in `root` names it: a URI
    /// relative to [`SOURCE_ROOT`] where it lies below `root`, each of its
    /// segments escaped as RFC 3986 escapes a path's (section 3.3); its
    /// `file` URI where it lies elsewhere.
    #[must_use]
    pub fn of(path: &Path, root: &Path) -> Self {
        let within = if path.is_absolute() {
            path.strip_prefix(root).ok()
        } else {
            Some(path)
        };
        let segments = within.and_then(|within| {
            within
                .components()
                .filter(|component| *component != Component::CurDir)
                .map(|component| match component {
                    Component::Normal(segment) => Some(atomos_uri::percent::write(
                        segment.as_bytes(),
                        atomos_uri::percent::SEGMENT,
                    )),
                    _ => None,
                })
                .collect::<Option<Vec<String>>>()
                .filter(|segments| !segments.is_empty())
        });
        match segments {
            Some(segments) => Self {
                uri: Some(segments.join("/")),
                uri_base_id: Some(SOURCE_ROOT.to_owned()),
            },
            None => Self {
                uri: atomos_uri::file::write(&lexical(&root.join(path))).ok(),
                uri_base_id: None,
            },
        }
    }

    /// The folder `root`, the base [`SOURCE_ROOT`] stands for in a log a
    /// command that ran there writes (§3.14.14): its `file` URI, ending in
    /// a slash, as a base's does.
    #[must_use]
    pub fn base(root: &Path) -> Self {
        Self {
            uri: atomos_uri::file::write(&lexical(root))
                .ok()
                .map(|uri| if uri.ends_with('/') { uri } else { uri + "/" }),
            uri_base_id: None,
        }
    }
}

/// `path` with each `..` taking away the segment before it and each `.`
/// left out: the path an absolute one names, written without either.
fn lexical(path: &Path) -> std::path::PathBuf {
    let mut kept = std::path::PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                kept.pop();
            }
            Component::CurDir => {}
            other => kept.push(other),
        }
    }
    kept
}

/// A log of a project's scanner, read: each of its runs, as far as a
/// finding of atomos is held to it (roadmap M4.107).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// Where it comes from: always a third party's, its author unverified.
    pub origin: Origin,
    /// Its runs, in its order.
    pub runs: Vec<Analysis>,
}

/// One run of a log, as atomos reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Analysis {
    /// The tool that ran, by its driver's name.
    pub tool: String,
    /// Its version, as the driver writes it: its `version`, else its
    /// `semanticVersion`.
    pub version: Option<String>,
    /// Whether it ran to the end: a run with no list of results did not
    /// (§3.14.23), and says nothing of what is open.
    pub completed: bool,
    /// The results it leaves open -- of the kinds `fail`, `review` and
    /// `open`, and not absent from it since its baseline -- counted by
    /// their rule's identifier, none for a result of no rule.
    pub open: BTreeMap<Option<String>, usize>,
    /// How many of those it suppresses itself: counted, and open all the
    /// same.
    pub suppressed: usize,
    /// Whether any of those bears on security or correctness, or may: a
    /// result whose rule is tagged neither -- by a tag `security` or
    /// `correctness`, or GitHub's `security-severity` -- bears on neither,
    /// and one of no rule or of a rule tagged nothing may bear on either
    /// (decision 0154: information only for what bears on none).
    pub bearing: bool,
    /// The SHA-256 digests it names of the artefacts it analysed.
    pub digests: BTreeSet<Digest>,
}

impl Analysis {
    /// How many results it leaves open.
    #[must_use]
    pub fn open_results(&self) -> usize {
        self.open.values().sum()
    }
}

impl Document {
    /// The SHA-256 digests it names of what it analysed: every run's.
    #[must_use]
    pub fn named(&self) -> BTreeSet<Digest> {
        self.runs
            .iter()
            .flat_map(|run| run.digests.iter().copied())
            .collect()
    }
}

atomos_error::error! {
    /// Why a log is no SARIF atomos reads.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It is larger than any log read.
        #[error("it is {bytes} bytes, more than the {limit} a SARIF log is read to")]
        Large {
            /// How large it is.
            bytes: usize,
            /// The most read.
            limit: usize,
        },
        /// It holds more entries than read.
        #[error("it holds more than {limit} entries")]
        Many {
            /// The most read.
            limit: usize,
        },
        /// It is no JSON, or not of SARIF's shape.
        #[error("it is no SARIF log: {why}")]
        Unread {
            /// What the reader said.
            why: String,
        },
        /// It is of another version of SARIF.
        #[error("it is SARIF {0}, and SARIF is read in version 2.1.0")]
        Version(String),
        /// It holds no run.
        #[error("it holds no run, and a scanner's log says what one run found")]
        Runless,
        /// A run of it is refused.
        #[error("its run {number}")]
        Run {
            /// The run, counted from one.
            number: usize,
            /// Why it is refused.
            #[source]
            refusal: Refusal,
        },
    }
}

atomos_error::error! {
    /// Why a run is refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// A result names a rule by a place no rule of the driver is at.
        #[error(
            "its result {result} names rule {index}, and its driver has {rules} rules: SARIF \
             counts a rule's place from 0, -1 where none is known (section 3.27.6)"
        )]
        RuleIndex {
            /// The result, counted from one.
            result: usize,
            /// The place it names.
            index: i64,
            /// How many rules the driver has.
            rules: usize,
        },
        /// A result names a component the tool does not have.
        #[error(
            "its result {result} names its rule among the rules of a component the tool does not \
             have: SARIF counts an extension's place from 0 (section 3.54)"
        )]
        Component {
            /// The result, counted from one.
            result: usize,
        },
        /// A result names its rule by a GUID no rule of its component has.
        #[error(
            "its result {result} names its rule by the GUID {guid}, and no rule of its component \
             has it (section 3.52.5)"
        )]
        RuleGuid {
            /// The result, counted from one.
            result: usize,
            /// The GUID it names.
            guid: String,
        },
        /// A result names its rule's place twice, as two places.
        #[error(
            "its result {result} names its rule at {index} and at {other}: SARIF requires its \
             ruleIndex and its rule's index to be one (section 3.27.6)"
        )]
        RulePlacedTwice {
            /// The result, counted from one.
            result: usize,
            /// The place `ruleIndex` names.
            index: i64,
            /// The place its rule's `index` names.
            other: i64,
        },
        /// A result names its rule twice, as two rules.
        #[error(
            "its result {result} names the rule `{id}`, and by its place the rule `{indexed}`: \
             SARIF requires both to name one rule (section 3.27.6)"
        )]
        RuleNamedTwice {
            /// The result, counted from one.
            result: usize,
            /// The identifier it names.
            id: String,
            /// The identifier of the rule at the place it names.
            indexed: String,
        },
        /// A result that is no failure is levelled.
        #[error(
            "its result {result} is of the kind `{kind}` and the level `{level}`: SARIF levels a \
             result other than `fail` `none` alone (section 3.27.10)"
        )]
        Levelled {
            /// The result, counted from one.
            result: usize,
            /// Its kind.
            kind: &'static str,
            /// Its level.
            level: &'static str,
        },
        /// An artefact's SHA-256 does not read.
        #[error("the sha-256 of its artifact {artifact}")]
        Digest {
            /// The artefact, counted from one.
            artifact: usize,
            /// Why it does not read.
            #[source]
            error: crate::evidence::Unwritten,
        },
    }
}

impl Kind {
    /// The word SARIF writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::NotApplicable => "notApplicable",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Review => "review",
            Self::Open => "open",
            Self::Informational => "informational",
        }
    }

    /// Whether a result of it leaves something open: a failure, one a
    /// person is to judge, and one the tool could not tell.
    #[must_use]
    pub fn open(self) -> bool {
        matches!(self, Self::Fail | Self::Review | Self::Open)
    }
}

/// The log `input` holds, read as a project's scanner's: a third party's,
/// its author unverified, whatever its tool says it is.
///
/// # Errors
///
/// [`Error`], for a log larger than [`BYTES`] or of more entries than
/// [`ENTRIES`], one that is no JSON or not of SARIF's shape, one of
/// another version, one of no run, and one whose run breaks a rule of the
/// specification on a member the form names.
pub fn read(input: &[u8]) -> Result<Document, Error> {
    if input.len() > BYTES {
        return Err(Error::Large {
            bytes: input.len(),
            limit: BYTES,
        });
    }
    crate::bounds::entries(input, ENTRIES).map_err(|_| Error::Many { limit: ENTRIES })?;
    let log = atomos_json::from_slice::<Log>(input).map_err(|error| Error::Unread {
        why: atomos_error::said(&error),
    })?;
    if log.version != VERSION {
        return Err(Error::Version(log.version));
    }
    if log.runs.is_empty() {
        return Err(Error::Runless);
    }
    let runs = log
        .runs
        .iter()
        .enumerate()
        .map(|(index, run)| {
            analysed(run).map_err(|refusal| Error::Run {
                number: index + 1,
                refusal,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Document {
        origin: Origin {
            format: Format::Sarif {
                version: VERSION.to_owned(),
            },
            sha256: Digest::of(input),
            writer: Writer::ThirdParty,
            authorship: Authorship::Unverified,
            authors: Vec::new(),
            supplier: None,
            moment: None,
        },
        runs,
    })
}

/// What `run` leaves open, and what it analysed.
fn analysed(run: &Run) -> Result<Analysis, Refusal> {
    let mut open = BTreeMap::new();
    let mut suppressed = 0;
    let mut bearing = false;
    for (index, result) in run.results.iter().flatten().enumerate() {
        let number = index + 1;
        let kind = result.kind.unwrap_or(Kind::Fail);
        if let Some(level) = result.level
            && kind != Kind::Fail
            && level != Level::None
        {
            return Err(Refusal::Levelled {
                result: number,
                kind: kind.word(),
                level: level.word(),
            });
        }
        let (rule, described) = rule_of(result, &run.tool, number)?;
        if !kind.open() || result.baseline_state == Some(BaselineState::Absent) {
            continue;
        }
        *open.entry(rule).or_insert(0) += 1;
        bearing |= bears(described);
        let answered = result.suppressions.iter().flatten().any(|suppression| {
            suppression.status.unwrap_or(SuppressionStatus::Accepted) == SuppressionStatus::Accepted
        });
        suppressed += usize::from(answered);
    }
    let digests = run
        .artifacts
        .iter()
        .enumerate()
        .filter_map(|(index, artifact)| artifact.hashes.get(SHA256).map(|hash| (index, hash)))
        .map(|(index, hash)| {
            hash.parse::<Digest>().map_err(|error| Refusal::Digest {
                artifact: index + 1,
                error,
            })
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    let driver = &run.tool.driver;
    Ok(Analysis {
        tool: driver.name.clone(),
        version: driver
            .version
            .clone()
            .or_else(|| driver.semantic_version.clone()),
        completed: run.results.is_some(),
        open,
        suppressed,
        bearing,
        digests,
    })
}

/// Whether a result of the rule `described` bears on security or
/// correctness, or may: its rule unknown or tagged nothing, or tagged
/// `security` or `correctness`, or weighed by `security-severity`.
fn bears(described: Option<&ReportingDescriptor>) -> bool {
    described.is_none_or(|rule| {
        let properties = &rule.properties;
        properties.tags.is_empty()
            || properties.named.contains_key(SECURITY_SEVERITY)
            || properties
                .tags
                .iter()
                .any(|tag| BEARING.contains(&tag.as_str()))
    })
}

/// The identifier of the rule `result`, the run's result `number`, is of
/// among the rules of `tool`'s component it names -- its driver where it
/// names none: by its `ruleId`, else its `rule`'s `id`, else the rule at
/// the place or of the GUID it names; none where it names none -- and the
/// rule itself where the component describes it.
fn rule_of<'a>(
    result: &Finding,
    tool: &'a Tool,
    number: usize,
) -> Result<(Option<String>, Option<&'a ReportingDescriptor>), Refusal> {
    let reference = result.rule.as_ref();
    let index = match (result.rule_index, reference.and_then(|rule| rule.index)) {
        (Some(index), Some(other)) if index != other => {
            return Err(Refusal::RulePlacedTwice {
                result: number,
                index,
                other,
            });
        }
        (index, other) => index.or(other),
    };
    let rules = match reference.and_then(|rule| rule.tool_component.as_ref()) {
        None => &tool.driver.rules,
        Some(component) => {
            &component_of(tool, component)
                .ok_or(Refusal::Component { result: number })?
                .rules
        }
    };
    let indexed = match index {
        None | Some(-1) => None,
        Some(index) => Some(
            usize::try_from(index)
                .ok()
                .and_then(|place| rules.get(place))
                .ok_or(Refusal::RuleIndex {
                    result: number,
                    index,
                    rules: rules.len(),
                })?,
        ),
    };
    let by_guid = match reference.and_then(|rule| rule.guid.as_deref()) {
        None => None,
        Some(guid) => Some(
            rules
                .iter()
                .find(|rule| rule.guid.as_deref() == Some(guid))
                .ok_or_else(|| Refusal::RuleGuid {
                    result: number,
                    guid: guid.to_owned(),
                })?,
        ),
    };
    let placed = match (indexed, by_guid) {
        (Some(indexed), Some(guided)) if indexed.id != guided.id => {
            return Err(Refusal::RuleNamedTwice {
                result: number,
                id: guided.id.clone(),
                indexed: indexed.id.clone(),
            });
        }
        (indexed, guided) => indexed.or(guided),
    };
    let named = result
        .rule_id
        .clone()
        .or_else(|| reference.and_then(|rule| rule.id.clone()));
    match (named, placed) {
        (Some(id), Some(placed)) if !same_rule(&id, &placed.id) => Err(Refusal::RuleNamedTwice {
            result: number,
            id,
            indexed: placed.id.clone(),
        }),
        (Some(id), placed) => {
            let described = placed.or_else(|| rules.iter().find(|rule| same_rule(&id, &rule.id)));
            Ok((Some(id), described))
        }
        (None, placed) => Ok((placed.map(|rule| rule.id.clone()), placed)),
    }
}

/// The component of `tool` that `reference` names: an extension by its
/// place, else the driver or an extension by its GUID, else by its name.
fn component_of<'a>(tool: &'a Tool, reference: &ComponentReference) -> Option<&'a ToolComponent> {
    let mut every = std::iter::once(&tool.driver).chain(&tool.extensions);
    match (reference.index, &reference.guid, &reference.name) {
        (Some(index), _, _) => usize::try_from(index)
            .ok()
            .and_then(|place| tool.extensions.get(place)),
        (None, Some(guid), _) => every.find(|component| component.guid.as_ref() == Some(guid)),
        (None, None, Some(name)) => every.find(|component| component.name == *name),
        (None, None, None) => None,
    }
}

/// Whether a result's `ruleId` names the rule `indexed`: the same
/// identifier, or one of its hierarchy below it, `CA2101/1` of `CA2101`
/// (§3.27.5).
fn same_rule(id: &str, indexed: &str) -> bool {
    id == indexed
        || id
            .strip_prefix(indexed)
            .is_some_and(|below| below.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::{Finding, Message, PropertyBag, Run, Tool, ToolComponent};

    /// A run of `tool` with `results`, nothing else said.
    fn run(tool: &str, results: Vec<Finding>) -> Run {
        Run {
            tool: Tool {
                driver: ToolComponent {
                    name: tool.to_owned(),
                    guid: None,
                    version: None,
                    semantic_version: None,
                    information_uri: None,
                    rules: Vec::new(),
                },
                extensions: Vec::new(),
            },
            results: Some(results),
            column_kind: None,
            original_uri_base_ids: std::collections::BTreeMap::new(),
            automation_details: None,
            artifacts: Vec::new(),
            invocations: Vec::new(),
        }
    }

    /// A result of `rule`, saying `text`, nothing else said.
    fn finding(rule: &str, text: &str) -> Finding {
        Finding {
            rule_id: Some(rule.to_owned()),
            rule_index: None,
            rule: None,
            kind: None,
            level: None,
            message: Message::text(text),
            locations: Vec::new(),
            related_locations: Vec::new(),
            partial_fingerprints: std::collections::BTreeMap::new(),
            suppressions: None,
            baseline_state: None,
            properties: PropertyBag::default(),
        }
    }

    mod written {
        use super::super::{
            ArtifactLocation, ColumnKind, Level, Log, PropertyBag, SCHEMA, SOURCE_ROOT,
            Suppression, SuppressionKind, SuppressionStatus, VERSION,
        };
        use super::{finding, run};

        /// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
        #[test]
        fn a_log_names_the_version_and_the_schema_of_sarif_2_1_0() {
            // What decides it: SARIF 2.1.0 §3.13.2 ("version ... SHALL be the string "2.1.0"") and
            // §3.13.3 (`$schema`, the URI of the schema the log conforms to), OASIS's URI of the
            // errata 01 schema.
            let written = Log::of(vec![run("atomos", Vec::new())])
                .written()
                .expect("written");
            let value: atomos_json::Value = atomos_json::from_slice(&written).expect("JSON");
            assert_eq!(value["version"], VERSION);
            assert_eq!(value["$schema"], SCHEMA);
            assert_eq!(VERSION, "2.1.0");
            assert!(
                written.ends_with(b"}\n"),
                "{}",
                String::from_utf8_lossy(&written)
            );
        }

        /// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
        #[test]
        fn a_run_that_found_nothing_writes_an_empty_list_of_results() {
            // What decides it: §3.14.23 -- a run that found nothing has an empty `results`; one
            // with no `results` did not run to its end.
            let written = Log::of(vec![run("atomos", Vec::new())])
                .written()
                .expect("written");
            let value: atomos_json::Value = atomos_json::from_slice(&written).expect("JSON");
            assert_eq!(value["runs"][0]["results"], atomos_json::json!([]));
        }

        /// Verifies: REQ-CLI-131. Technique: syntax. Oracle: specification.
        #[test]
        fn members_are_written_in_sarif_s_own_spelling() {
            // What decides it: the specification's property names (`ruleId`, `columnKind`,
            // `unicodeCodePoints`, `uriBaseId`, `partialFingerprints`, `inSource`/`external`).
            let mut one = finding("open-port", "port 22 is open");
            one.level = Some(Level::Warning);
            one.partial_fingerprints
                .insert("atomosFinding/v1".to_owned(), "ab".to_owned());
            one.suppressions = Some(vec![Suppression {
                kind: SuppressionKind::External,
                status: Some(SuppressionStatus::Accepted),
                justification: Some("a test machine".to_owned()),
            }]);
            let mut ran = run("atomos", vec![one]);
            ran.column_kind = Some(ColumnKind::UnicodeCodePoints);
            let written =
                String::from_utf8(Log::of(vec![ran]).written().expect("written")).expect("UTF-8");
            for member in [
                "\"ruleId\": \"open-port\"",
                "\"level\": \"warning\"",
                "\"columnKind\": \"unicodeCodePoints\"",
                "\"partialFingerprints\"",
                "\"atomosFinding/v1\": \"ab\"",
                "\"kind\": \"external\"",
                "\"status\": \"accepted\"",
                "\"justification\": \"a test machine\"",
            ] {
                assert!(written.contains(member), "{member} in {written}");
            }
        }

        /// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
        #[test]
        fn a_file_below_the_folder_the_command_ran_in_is_named_relative_to_it() {
            // What decides it: §3.4.3 and §3.4.4 (a relative reference with its base, else an
            // absolute URI) and RFC 3986 section 3.3 (each segment's escapes; `/` between them).
            let root = std::path::Path::new("/work/repo");
            let of = |path: &str| ArtifactLocation::of(std::path::Path::new(path), root);
            let relative = |uri: &str| ArtifactLocation {
                uri: Some(uri.to_owned()),
                uri_base_id: Some(SOURCE_ROOT.to_owned()),
            };
            assert_eq!(of("site/gw.atomos.yaml"), relative("site/gw.atomos.yaml"));
            assert_eq!(of("./gw.atomos.yaml"), relative("gw.atomos.yaml"));
            assert_eq!(
                of("/work/repo/my site/k\u{f6}ln.atomos.yaml"),
                relative("my%20site/k%C3%B6ln.atomos.yaml")
            );
            assert_eq!(
                of("/elsewhere/gw.atomos.yaml"),
                ArtifactLocation {
                    uri: Some("file:///elsewhere/gw.atomos.yaml".to_owned()),
                    uri_base_id: None,
                }
            );
            assert_eq!(
                of("../gw.atomos.yaml").uri.as_deref(),
                Some("file:///work/gw.atomos.yaml")
            );
            // `.` and `..` resolved by their words alone, never by what the file system holds.
            assert_eq!(
                super::super::lexical(std::path::Path::new("./site/old/../gw.atomos.yaml")),
                std::path::Path::new("site/gw.atomos.yaml")
            );
            assert_eq!(
                ArtifactLocation::base(root).uri.as_deref(),
                Some("file:///work/repo/")
            );
        }

        /// Verifies: REQ-CLI-131. Technique: metamorphic. Oracle: relation.
        #[test]
        fn what_a_log_writes_reads_back_as_it_was() {
            // What decides it: the form itself -- a log atomos writes is a log atomos reads, member
            // for member, but the property bags it writes alone.
            let mut one = finding("open-port", "port 22 is open");
            one.properties.tags.insert("security".to_owned());
            let mut log = Log::of(vec![run("atomos", vec![one])]);
            let written = log.written().expect("written");
            let read: Log = atomos_json::from_slice(&written).expect("read");
            if let Some(results) = log.runs[0].results.as_mut() {
                results[0].properties = PropertyBag::default();
            }
            assert_eq!(read, log);
        }
    }

    mod reading {
        use super::super::{
            BYTES, ENTRIES, Error, Kind, Level, Refusal, Suppression, SuppressionKind,
            SuppressionStatus, read,
        };

        /// `results` as the one run of a log of `tool`, written.
        fn log_of(results: &str) -> Vec<u8> {
            format!(
                r#"{{"version": "2.1.0", "runs": [{{"tool": {{"driver": {{"name": "scanner",
                "version": "1.2", "rules": [{{"id": "R1"}}, {{"id": "R2"}}]}}}},
                "results": {results}}}]}}"#
            )
            .into_bytes()
        }

        /// Verifies: REQ-SCAN-78. Technique: partition. Oracle: specification.
        #[test]
        fn the_specification_s_least_log_reads_as_one_run_that_found_nothing() {
            // What decides it: the least log the specification allows -- `version`, and a run of a
            // driver named, its `results` empty (§3.13, §3.14.23, §3.19.8).
            let document = read(
                br#"{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeScanner"}},
                "results": []}]}"#,
            )
            .expect("read");
            assert_eq!(document.runs.len(), 1);
            let run = &document.runs[0];
            assert_eq!(run.tool, "CodeScanner");
            assert!(run.completed && run.open.is_empty() && run.digests.is_empty());
        }

        /// Verifies: REQ-SCAN-78. Technique: decision-table. Oracle: specification.
        #[test]
        fn results_are_counted_open_by_their_rule_and_kind() {
            // What decides it: the specification's meaning of each kind -- a failure, a review and
            // an open question leave something open; a pass, what does not apply and information do
            // not; a result absent since the baseline is gone.
            let document = read(&log_of(
                r#"[
                {"ruleId": "R1", "message": {"text": "a"}},
                {"ruleId": "R1", "kind": "fail", "level": "error", "message": {"text": "b"}},
                {"ruleIndex": 1, "kind": "review", "message": {"text": "c"}},
                {"rule": {"id": "R2"}, "kind": "open", "message": {"text": "d"}},
                {"ruleId": "R1", "kind": "pass", "message": {"text": "e"}},
                {"ruleId": "R1", "kind": "notApplicable", "message": {"text": "f"}},
                {"kind": "informational", "level": "none", "message": {"text": "g"}},
                {"ruleId": "R1", "baselineState": "absent", "message": {"text": "h"}},
                {"message": {"text": "i"}}
            ]"#,
            ))
            .expect("read");
            let run = &document.runs[0];
            assert_eq!(run.version.as_deref(), Some("1.2"));
            assert_eq!(
                run.open.iter().collect::<Vec<_>>(),
                [
                    (&None, &1),
                    (&Some("R1".to_owned()), &2),
                    (&Some("R2".to_owned()), &2)
                ]
            );
            assert_eq!(run.open_results(), 5);
            assert!(
                [Kind::Fail, Kind::Review, Kind::Open]
                    .iter()
                    .all(|kind| kind.open())
                    && [Kind::Pass, Kind::NotApplicable, Kind::Informational]
                        .iter()
                        .all(|kind| !kind.open())
            );
        }

        /// Verifies: REQ-SCAN-78. Technique: decision-table. Oracle: specification.
        #[test]
        fn what_a_log_suppresses_itself_is_counted_and_stays_open() {
            // What decides it: decision 0281's raise-only rule -- what a log answers itself lowers
            // nothing; a project acknowledges by its one `acknowledge:` block (0276 CD-F4).
            let document = read(&log_of(
                r#"[
                {"ruleId": "R1", "message": {"text": "a"}, "suppressions": [{"kind": "inSource"}]},
                {"ruleId": "R1", "message": {"text": "b"},
                 "suppressions": [{"kind": "external", "status": "underReview"}]},
                {"ruleId": "R1", "message": {"text": "c"},
                 "suppressions": [{"kind": "external", "status": "rejected"},
                                  {"kind": "inSource", "status": "accepted"}]},
                {"ruleId": "R1", "message": {"text": "d"}, "suppressions": []}
            ]"#,
            ))
            .expect("read");
            let run = &document.runs[0];
            assert_eq!(run.open_results(), 4);
            assert_eq!(run.suppressed, 2);
            let suppression = Suppression {
                kind: SuppressionKind::InSource,
                status: None,
                justification: None,
            };
            assert_eq!(
                suppression.status.unwrap_or(SuppressionStatus::Accepted),
                SuppressionStatus::Accepted
            );
        }

        /// Verifies: REQ-SCAN-78. Technique: partition. Oracle: specification.
        #[test]
        fn a_run_with_no_list_of_results_did_not_run_to_its_end() {
            // What decides it: §3.14.23 -- `results` absent or null: the tool did not run to its
            // end, and says nothing of what is open.
            for results in ["", r#", "results": null"#] {
                let document = read(
                    format!(
                        r#"{{"version": "2.1.0", "runs": [{{"tool": {{"driver": {{"name": "s"}}}}{results}}}]}}"#
                    )
                    .as_bytes(),
                )
                .expect("read");
                assert!(!document.runs[0].completed, "{results}");
            }
        }

        /// Verifies: REQ-SCAN-78. Technique: partition. Oracle: specification.
        #[test]
        fn artefacts_name_the_digests_of_what_was_analysed() {
            // What decides it: §3.24.11 -- an artefact's hashes by IANA's names of hash functions,
            // `sha-256` among them; what other hashes name is not a SHA-256.
            let digest = "a".repeat(64);
            let document = read(
                format!(
                    r#"{{"version": "2.1.0", "runs": [{{"tool": {{"driver": {{"name": "s"}}}},
                    "results": [], "artifacts": [{{"hashes": {{"sha-256": "{digest}",
                    "sha-1": "b"}}}}, {{"location": {{"uri": "a.c"}}}}]}}]}}"#
                )
                .as_bytes(),
            )
            .expect("read");
            assert_eq!(
                document
                    .named()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                [digest]
            );
        }

        /// Verifies: REQ-SCAN-78. Technique: syntax. Oracle: specification.
        #[test]
        fn every_rule_a_member_named_is_held_to_the_specification() {
            // What decides it: §3.13.2 (version), §3.27.6 (a rule's place, from 0, -1 where none,
            // and one rule named twice the same), §3.27.10 (a result not `fail` levelled `none`
            // alone), §3.24.11 (a SHA-256 of 64 hexadecimal digits).
            let refused = |text: &str| read(text.as_bytes()).expect_err(text);
            assert_eq!(
                refused(r#"{"version": "2.0.0", "runs": []}"#),
                Error::Version("2.0.0".to_owned())
            );
            assert_eq!(
                refused(r#"{"version": "2.1.0", "runs": null}"#),
                Error::Runless
            );
            let run_refusal = |results: &str| match read(&log_of(results)) {
                Err(Error::Run { number: 1, refusal }) => refusal,
                other => panic!("{results}: {other:?}"),
            };
            assert_eq!(
                run_refusal(r#"[{"ruleIndex": 2, "message": {"text": "a"}}]"#),
                Refusal::RuleIndex {
                    result: 1,
                    index: 2,
                    rules: 2
                }
            );
            assert_eq!(
                run_refusal(r#"[{"rule": {"index": -2}, "message": {"text": "a"}}]"#),
                Refusal::RuleIndex {
                    result: 1,
                    index: -2,
                    rules: 2
                }
            );
            assert_eq!(
                run_refusal(r#"[{"ruleId": "R2", "ruleIndex": 0, "message": {"text": "a"}}]"#),
                Refusal::RuleNamedTwice {
                    result: 1,
                    id: "R2".to_owned(),
                    indexed: "R1".to_owned()
                }
            );
            assert_eq!(
                run_refusal(r#"[{"kind": "pass", "level": "error", "message": {"text": "a"}}]"#),
                Refusal::Levelled {
                    result: 1,
                    kind: "pass",
                    level: "error"
                }
            );
            let digest = refused(
                r#"{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "s"}},
                "artifacts": [{"hashes": {"sha-256": "beef"}}]}]}"#,
            );
            assert!(
                matches!(
                    &digest,
                    Error::Run {
                        refusal: Refusal::Digest { artifact: 1, .. },
                        ..
                    }
                ),
                "{digest:?}"
            );
        }

        /// Verifies: REQ-SCAN-78. Technique: boundary. Oracle: specification.
        #[test]
        fn a_rule_s_identifier_and_its_place_agree_down_its_hierarchy() {
            // What decides it: §3.27.5 -- a hierarchical `ruleId`, `CA2101/1`, is of the rule
            // `CA2101`; `R10` is of none named `R1`.
            assert_eq!(
                read(&log_of(
                    r#"[{"ruleId": "R1/sub", "ruleIndex": 0, "message": {"text": "a"}}]"#
                ))
                .expect("read")
                .runs[0]
                    .open
                    .keys()
                    .collect::<Vec<_>>(),
                [&Some("R1/sub".to_owned())]
            );
            assert!(matches!(
                read(&log_of(
                    r#"[{"ruleId": "R10", "ruleIndex": 0, "message": {"text": "a"}}]"#
                )),
                Err(Error::Run {
                    refusal: Refusal::RuleNamedTwice { .. },
                    ..
                })
            ));
        }

        /// Verifies: REQ-SCAN-78. Technique: syntax. Oracle: specification.
        /// Verifies: REQ-SCAN-78. Technique: partition. Oracle: specification.
        #[test]
        fn a_rule_of_an_extension_is_found_among_that_extension_s_rules() {
            // What decides it: sections 3.18.3, 3.27.6, 3.52.6 and 3.54 -- a
            // result whose rule names its tool component is of that
            // component's rules, by its place among the tool's extensions
            // or by its name, as CodeQL writes its query pack's; a place no
            // extension is at, and two places for one rule, are refused.
            let log = |result: &str| {
                format!(
                    r#"{{"version": "2.1.0", "runs": [{{"tool": {{"driver": {{"name": "CodeQL"}},
                    "extensions": [{{"name": "codeql/javascript-queries",
                        "rules": [{{"id": "js/xss"}}, {{"id": "js/sql-injection"}}]}}]}},
                    "results": [{result}]}}]}}"#
                )
                .into_bytes()
            };
            let by_place = read(&log(r#"{"ruleId": "js/sql-injection", "ruleIndex": 1,
                "rule": {"id": "js/sql-injection", "index": 1, "toolComponent": {"index": 0}},
                "message": {"text": "a"}}"#))
            .expect("read");
            assert_eq!(
                by_place.runs[0].open.keys().collect::<Vec<_>>(),
                [&Some("js/sql-injection".to_owned())]
            );
            let by_name = read(&log(
                r#"{"rule": {"index": 0, "toolComponent": {"name": "codeql/javascript-queries"}},
                "message": {"text": "a"}}"#,
            ))
            .expect("read");
            assert_eq!(
                by_name.runs[0].open.keys().collect::<Vec<_>>(),
                [&Some("js/xss".to_owned())]
            );
            let refusal = |result: &str| match read(&log(result)) {
                Err(Error::Run { refusal, .. }) => refusal,
                other => panic!("{result}: {other:?}"),
            };
            assert_eq!(
                refusal(
                    r#"{"rule": {"index": 0, "toolComponent": {"index": 1}}, "message": {"text": "a"}}"#
                ),
                Refusal::Component { result: 1 }
            );
            assert_eq!(
                refusal(
                    r#"{"ruleIndex": 0, "rule": {"index": 1, "toolComponent": {"index": 0}}, "message": {"text": "a"}}"#
                ),
                Refusal::RulePlacedTwice {
                    result: 1,
                    index: 0,
                    other: 1
                }
            );
            assert_eq!(
                refusal(r#"{"ruleIndex": 0, "message": {"text": "a"}}"#),
                Refusal::RuleIndex {
                    result: 1,
                    index: 0,
                    rules: 0
                }
            );
            // §3.54.2 and §3.54.3: a reference to a component names it by its place or its
            // name; one naming neither names none.
            assert_eq!(
                refusal(r#"{"rule": {"index": 0, "toolComponent": {}}, "message": {"text": "a"}}"#),
                Refusal::Component { result: 1 }
            );
        }

        /// Verifies: REQ-SCAN-78. Technique: partition. Oracle: specification.
        #[test]
        fn a_component_and_a_rule_named_by_their_guid_are_found_by_it() {
            // What decides it: §3.54.4 -- a reference names a component by its GUID alone --
            // and §3.52.5, a rule by its GUID; one no component or rule has, or a GUID and a
            // place naming two rules, is refused.
            let log = |result: &str| {
                format!(
                    r#"{{"version": "2.1.0", "runs": [{{"tool": {{"driver": {{"name": "Analyser"}},
                    "extensions": [{{"name": "pack", "guid": "4f1c-pack",
                        "rules": [{{"id": "p/one", "guid": "4f1c-one"}},
                                  {{"id": "p/two", "guid": "4f1c-two"}}]}}]}},
                    "results": [{result}]}}]}}"#
                )
                .into_bytes()
            };
            let by_guid = read(&log(
                r#"{"rule": {"guid": "4f1c-two", "toolComponent": {"guid": "4f1c-pack"}},
                "message": {"text": "a"}}"#,
            ))
            .expect("read");
            assert_eq!(
                by_guid.runs[0].open.keys().collect::<Vec<_>>(),
                [&Some("p/two".to_owned())]
            );
            let refusal = |result: &str| match read(&log(result)) {
                Err(Error::Run { refusal, .. }) => refusal,
                other => panic!("{result}: {other:?}"),
            };
            assert_eq!(
                refusal(
                    r#"{"rule": {"guid": "4f1c-one", "toolComponent": {"guid": "none"}}, "message": {"text": "a"}}"#
                ),
                Refusal::Component { result: 1 }
            );
            assert_eq!(
                refusal(
                    r#"{"rule": {"guid": "none", "toolComponent": {"guid": "4f1c-pack"}}, "message": {"text": "a"}}"#
                ),
                Refusal::RuleGuid {
                    result: 1,
                    guid: "none".to_owned()
                }
            );
            assert_eq!(
                refusal(
                    r#"{"rule": {"index": 0, "guid": "4f1c-two", "toolComponent": {"index": 0}}, "message": {"text": "a"}}"#
                ),
                Refusal::RuleNamedTwice {
                    result: 1,
                    id: "p/two".to_owned(),
                    indexed: "p/one".to_owned()
                }
            );
        }

        /// Verifies: REQ-SCAN-78. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_run_bears_on_security_or_correctness_unless_its_rules_say_they_do_not() {
            // What decides it: decision 0154 -- information only for what bears on neither
            // security nor correctness -- read from a rule's tags (§3.8.2), CodeQL's `security`
            // and `correctness`, and GitHub's `security-severity`; a rule tagged nothing, or no
            // rule, may bear on either. Only open results count.
            let bearing = |rule: &str, result: &str| {
                let log = format!(
                    r#"{{"version": "2.1.0", "runs": [{{"tool": {{"driver": {{"name": "Analyser",
                    "rules": [{rule}]}}}}, "results": [{result}]}}]}}"#
                );
                read(log.as_bytes()).expect("read").runs[0].bearing
            };
            let of_r1 = r#"{"ruleId": "R1", "message": {"text": "a"}}"#;
            let tagged =
                |tags: &str| format!(r#"{{"id": "R1", "properties": {{"tags": [{tags}]}}}}"#);
            assert!(!bearing(
                &tagged(r#""maintainability", "readability""#),
                of_r1
            ));
            assert!(bearing(&tagged(r#""maintainability", "security""#), of_r1));
            assert!(bearing(&tagged(r#""correctness""#), of_r1));
            assert!(bearing(
                r#"{"id": "R1", "properties": {"tags": ["style"], "security-severity": "8.8", "precision": 3}}"#,
                of_r1
            ));
            assert!(bearing(r#"{"id": "R1"}"#, of_r1));
            assert!(bearing(
                &tagged(r#""style""#),
                r#"{"ruleId": "R9", "message": {"text": "a"}}"#
            ));
            assert!(!bearing(
                r#"{"id": "R1"}"#,
                r#"{"ruleId": "R1", "kind": "pass", "message": {"text": "a"}}"#
            ));
        }

        /// Verifies: REQ-SCAN-78. Technique: exhaustive. Oracle: specification.
        #[test]
        fn every_kind_and_level_is_said_with_the_specification_s_word() {
            // What decides it: §3.27.9's kinds and §3.27.10's levels, each word as the
            // specification writes it, read back as the same value.
            let kinds = [
                ("notApplicable", Kind::NotApplicable),
                ("pass", Kind::Pass),
                ("fail", Kind::Fail),
                ("review", Kind::Review),
                ("open", Kind::Open),
                ("informational", Kind::Informational),
            ];
            for (word, kind) in kinds {
                assert_eq!(kind.word(), word);
                let read: Kind = atomos_json::from_str(&format!("\"{word}\"")).expect("a kind");
                assert_eq!(read, kind);
            }
            let levels = [
                ("none", Level::None),
                ("note", Level::Note),
                ("warning", Level::Warning),
                ("error", Level::Error),
            ];
            for (word, level) in levels {
                assert_eq!(level.word(), word);
                let read: Level = atomos_json::from_str(&format!("\"{word}\"")).expect("a level");
                assert_eq!(read, level);
            }
        }

        #[test]
        fn what_is_no_sarif_is_refused_saying_why() {
            // What decides it: §3.13 and §3.27 -- `version` and `runs` are required of a log, a
            // driver's `name` and a result's `message` of theirs, and a level is one of four words.
            for text in [
                "[]",
                r#"{"runs": []}"#,
                r#"{"version": "2.1.0", "runs": [{"tool": {"driver": {}}}]}"#,
                r#"{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "s"}},
                    "results": [{"ruleId": "R1"}]}]}"#,
                r#"{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "s"}},
                    "results": [{"level": "fatal", "message": {"text": "a"}}]}]}"#,
            ] {
                assert!(
                    matches!(read(text.as_bytes()), Err(Error::Unread { .. })),
                    "{text}"
                );
            }
        }

        /// Verifies: REQ-SCAN-78. Technique: boundary. Oracle: specification.
        #[test]
        fn a_log_is_read_within_its_bytes_and_its_entries() {
            // What decides it: the bounds themselves, counted before anything is built.
            let large = vec![b' '; BYTES + 1];
            assert_eq!(
                read(&large),
                Err(Error::Large {
                    bytes: BYTES + 1,
                    limit: BYTES
                })
            );
            let many = format!("[{}0]", "0,".repeat(ENTRIES));
            assert_eq!(read(many.as_bytes()), Err(Error::Many { limit: ENTRIES }));
        }

        /// Verifies: REQ-SCAN-78. Technique: partition. Oracle: specification.
        #[test]
        fn the_log_is_a_third_party_s_its_author_unverified() {
            // What decides it: decision 0281, R1 -- whoever hands a log over, atomos writes no
            // SARIF it reads back as its own, and vouches for no author.
            let document = read(&log_of("[]")).expect("read");
            assert_eq!(document.origin.writer, crate::evidence::Writer::ThirdParty);
            assert_eq!(document.origin.format.to_string(), "SARIF 2.1.0");
            assert_eq!(
                document.origin.sha256,
                crate::evidence::Digest::of(&log_of("[]"))
            );
        }
    }

    mod written_and_read {
        use super::super::{Finding, Kind, Level, Log, Message, read};
        use super::{finding, run};

        proptest::proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            /// Verifies: REQ-SCAN-78, REQ-CLI-131. Technique: property. Oracle: relation.
            /// What the one form writes, the one reader reads: every result
            /// written of a kind that leaves something open is counted by
            /// its rule, and none other.
            #[test]
            fn every_open_result_written_is_counted_by_its_rule(
                results in proptest::collection::vec((0..3_usize, 0..6_usize), 0..24),
            ) {
                let kinds = [
                    Kind::Fail, Kind::Review, Kind::Open,
                    Kind::Pass, Kind::NotApplicable, Kind::Informational,
                ];
                let written: Vec<Finding> = results
                    .iter()
                    .map(|(rule, kind)| Finding {
                        kind: Some(kinds[*kind]),
                        level: (kinds[*kind] == Kind::Fail).then_some(Level::Warning),
                        message: Message::text("found"),
                        ..finding(&format!("R{rule}"), "found")
                    })
                    .collect();
                let log = Log::of(vec![run("scanner", written)]).written().expect("written");
                let document = read(&log).expect("read");
                for rule in 0..3_usize {
                    let expected = results
                        .iter()
                        .filter(|(of, kind)| *of == rule && kinds[*kind].open())
                        .count();
                    let counted = document.runs[0]
                        .open
                        .get(&Some(format!("R{rule}")))
                        .copied()
                        .unwrap_or(0);
                    proptest::prop_assert_eq!(counted, expected);
                }
            }
        }
    }
}
