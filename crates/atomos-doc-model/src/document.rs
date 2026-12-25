// SPDX-License-Identifier: Apache-2.0

//! The release document's model, `atomos.doc/1`: the document control and
//! the parts whose sources atomos builds today, each part present with its
//! content or not applicable with its reason (decision 0314, the design's
//! table of contents in `docs/planning/the-release-document.md` §3).
//!
//! A part whose source is not built has no type here: the document never
//! states as present what is not built, and it carries no list of what is
//! planned (decision 0314 §1). The parts of the ledger (LED), the key
//! register (KEY), the device directory (DIR), the plane's observations
//! (OBS) and the compliance mappings (MAP) are each a variant of [`Part`]
//! their own block adds, beside its collector; the observed part (Q-358)
//! is a member of [`Document`] the observations' block adds with its
//! digest.
//!
//! **Pseudonymous by default** (Q-489): the model holds roles, machine
//! names and duties -- no administrator's name (each is `Admin #n`), no
//! account's (each is `account-<n>`), no finding's free text and no
//! acknowledgement's reason, which may name either. What it takes as
//! written is what the project writes for it: an emergency contact's
//! telephone number and mail address, which `atomos validate` warns of
//! where a mailbox reads like a person's name, and the names of machines
//! and of `WireGuard` peers in claims, which an operator chooses.

use crate::element::{
    Applicability, Definitions, Element, List, Listing, Malformed, Members, Text, choice,
    enumeration, record, variant, word_of, wrong,
};
use crate::json::Value;
use crate::scalar::{Count, Language, Level, Sha512};

/// The identifier of the schema the model is an instance of, written in
/// its member `schema` (decision 0314 §4).
pub const SCHEMA: &str = "urn:atomos:schema:doc:1";

/// The release document's model of a project: what its configuration says
/// and its build derived and analysed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// The design part: known before a version is approved, whose digest
    /// the plan the approvers sign will carry (Q-358) once roadmap M9.16
    /// builds that plan.
    pub design: Design,
}

impl Document {
    /// The SHA-512 of the design part's canonical JSON (RFC 8785): what the
    /// plan the approvers sign will name it by (Q-358), once roadmap M9.16
    /// builds that plan.
    #[must_use]
    pub fn design_digest(&self) -> [u8; 64] {
        atomos_cryptography::digest::content_sha512(
            crate::json::write(&self.design.encode()).as_bytes(),
        )
    }

    /// The model's canonical JSON (RFC 8785): `model.json`'s bytes.
    #[must_use]
    pub fn canonical(&self) -> String {
        crate::json::write(&self.encode())
    }
}

impl Element for Document {
    fn encode(&self) -> Value {
        crate::element::object(vec![
            ("schema", Value::Text(SCHEMA.to_owned())),
            ("design", self.design.encode()),
        ])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let schema: Text = members.take("schema")?;
        if schema.as_text() != SCHEMA {
            return Err(wrong(&format!("{at}/schema"), SCHEMA));
        }
        let design = members.take("design")?;
        members.end()?;
        Ok(Self { design })
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("document", |definitions| {
            record(vec![
                (
                    "schema",
                    crate::element::object(vec![("const", Value::Text(SCHEMA.to_owned()))]),
                ),
                ("design", Design::schema(definitions)),
            ])
        })
    }
}

/// The design part: the document control and every part that applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Design {
    /// Whose document it is and what it is of.
    pub control: Control,
    /// The parts, each once, in the table of contents' order.
    pub parts: Parts,
}

impl Element for Design {
    fn encode(&self) -> Value {
        crate::element::object(vec![
            ("control", self.control.encode()),
            ("parts", self.parts.encode()),
        ])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let control = members.take("control")?;
        let parts = members.take("parts")?;
        members.end()?;
        Ok(Self { control, parts })
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("design", |definitions| {
            record(vec![
                ("control", Control::schema(definitions)),
                ("parts", Parts::schema(definitions)),
            ])
        })
    }
}

/// The document control's identification: the project's metadata (Q-504)
/// and the project it is of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Control {
    /// The organisation, as it names itself.
    pub organisation: Text,
    /// The project's title.
    pub title: Text,
    /// The project's name, as its configuration declares it.
    pub project: Text,
    /// The organisation's language, a BCP 47 tag: the first page's.
    pub language: Language,
}

impl Element for Control {
    fn encode(&self) -> Value {
        crate::element::object(vec![
            ("organisation", self.organisation.encode()),
            ("title", self.title.encode()),
            ("project", self.project.encode()),
            ("language", self.language.encode()),
        ])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let control = Self {
            organisation: members.take("organisation")?,
            title: members.take("title")?,
            project: members.take("project")?,
            language: members.take("language")?,
        };
        members.end()?;
        Ok(control)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("control", |definitions| {
            record(vec![
                ("organisation", Text::schema(definitions)),
                ("title", Text::schema(definitions)),
                ("project", Text::schema(definitions)),
                ("language", Language::schema(definitions)),
            ])
        })
    }
}

/// A part of the document whose source atomos builds: each the chapter of
/// the design's table of contents it fills.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// Chapter 4, the system context: the sites and machines in scope (CFG).
    SystemContext(Applicability<SystemContext>),
    /// Chapter 25, the risk analysis: the project's scale, each machine's
    /// level and its findings with their answers (ANA, decision 0154).
    RiskAnalysis(Applicability<RiskAnalysis>),
    /// Chapter 28, the software inventory: each image's bill of materials
    /// (SBOM, decision 0046).
    SoftwareInventory(Applicability<SoftwareInventory>),
    /// Chapter 30, the test evidence: every claim the build carries and how
    /// it is broken (TST).
    TestEvidence(Applicability<TestEvidence>),
    /// Chapter 32's contacts: whom to reach in an emergency, each by duty
    /// (DOC, Q-504).
    EmergencyContacts(Applicability<EmergencyContacts>),
}

impl Part {
    /// Every variant's word, the table of contents' order.
    pub const WORDS: [&str; 5] = [
        "system_context",
        "risk_analysis",
        "software_inventory",
        "test_evidence",
        "emergency_contacts",
    ];

    /// The word its member is named with.
    #[must_use]
    pub fn word(&self) -> &'static str {
        Self::WORDS[self.place()]
    }

    /// Its place in the table of contents, from 0.
    fn place(&self) -> usize {
        match self {
            Self::SystemContext(_) => 0,
            Self::RiskAnalysis(_) => 1,
            Self::SoftwareInventory(_) => 2,
            Self::TestEvidence(_) => 3,
            Self::EmergencyContacts(_) => 4,
        }
    }
}

/// The parts of a design: one at least, each once, in the table of
/// contents' order -- a document with a chapter twice, or out of its
/// place, is no document this type holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parts(List<Part>);

/// Parts of which one comes twice, or before one it follows.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the part {0} comes twice or before one it follows, where each is once, in the table of \
     contents' order"
)]
pub struct Disordered(pub &'static str);

impl Parts {
    /// `parts`, where each is once and in the table of contents' order.
    ///
    /// # Errors
    ///
    /// [`Disordered`], naming the first part out of its place.
    pub fn new(parts: List<Part>) -> Result<Self, Disordered> {
        let mut last = None;
        for part in parts.items() {
            if last.is_some_and(|last| part.place() <= last) {
                return Err(Disordered(part.word()));
            }
            last = Some(part.place());
        }
        Ok(Self(parts))
    }

    /// The parts, in their order.
    #[must_use]
    pub fn items(&self) -> &[Part] {
        self.0.items()
    }
}

impl Element for Parts {
    fn encode(&self) -> Value {
        self.0.encode()
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        Self::new(List::decode(value, at)?).map_err(|Disordered(part)| Malformed {
            at: at.to_owned(),
            problem: format!(
                "the part {part} out of its place: each part once, in the table of contents' order"
            ),
        })
    }

    fn schema(definitions: &mut Definitions) -> Value {
        // The order and the once are the type's and the reader's: JSON
        // Schema's `uniqueItems` compares whole values, not their kinds.
        List::<Part>::schema(definitions)
    }
}

impl Element for Part {
    fn encode(&self) -> Value {
        let content = match self {
            Self::SystemContext(part) => part.encode(),
            Self::RiskAnalysis(part) => part.encode(),
            Self::SoftwareInventory(part) => part.encode(),
            Self::TestEvidence(part) => part.encode(),
            Self::EmergencyContacts(part) => part.encode(),
        };
        crate::element::object(vec![(self.word(), content)])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let (name, content, place) = variant(value, at)?;
        Ok(match name {
            "system_context" => Self::SystemContext(Applicability::decode(content, &place)?),
            "risk_analysis" => Self::RiskAnalysis(Applicability::decode(content, &place)?),
            "software_inventory" => {
                Self::SoftwareInventory(Applicability::decode(content, &place)?)
            }
            "test_evidence" => Self::TestEvidence(Applicability::decode(content, &place)?),
            "emergency_contacts" => {
                Self::EmergencyContacts(Applicability::decode(content, &place)?)
            }
            _ => {
                return Err(wrong(
                    at,
                    &format!("one of the parts {}", Self::WORDS.join(", ")),
                ));
            }
        })
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("part", |definitions| {
            choice(vec![
                (
                    "system_context",
                    Applicability::<SystemContext>::schema(definitions),
                ),
                (
                    "risk_analysis",
                    Applicability::<RiskAnalysis>::schema(definitions),
                ),
                (
                    "software_inventory",
                    Applicability::<SoftwareInventory>::schema(definitions),
                ),
                (
                    "test_evidence",
                    Applicability::<TestEvidence>::schema(definitions),
                ),
                (
                    "emergency_contacts",
                    Applicability::<EmergencyContacts>::schema(definitions),
                ),
            ])
        })
    }
}

/// The sites and machines in the project's scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemContext {
    /// Every site, as the project declares them.
    pub sites: List<Site>,
    /// Every machine, as the project declares them.
    pub machines: List<Machine>,
}

impl Element for SystemContext {
    fn encode(&self) -> Value {
        crate::element::object(vec![
            ("sites", self.sites.encode()),
            ("machines", self.machines.encode()),
        ])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let context = Self {
            sites: members.take("sites")?,
            machines: members.take("machines")?,
        };
        members.end()?;
        Ok(context)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("system_context", |definitions| {
            record(vec![
                ("sites", List::<Site>::schema(definitions)),
                ("machines", List::<Machine>::schema(definitions)),
            ])
        })
    }
}

/// A place machines are at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// Its name.
    pub name: Text,
    /// The timezone of its machines' clocks, an IANA name.
    pub timezone: Text,
    /// How many people work from it.
    pub people: Count,
}

impl Element for Site {
    fn encode(&self) -> Value {
        crate::element::object(vec![
            ("name", self.name.encode()),
            ("timezone", self.timezone.encode()),
            ("people", self.people.encode()),
        ])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let site = Self {
            name: members.take("name")?,
            timezone: members.take("timezone")?,
            people: members.take("people")?,
        };
        members.end()?;
        Ok(site)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("site", |definitions| {
            record(vec![
                ("name", Text::schema(definitions)),
                ("timezone", Text::schema(definitions)),
                ("people", Count::schema(definitions)),
            ])
        })
    }
}

/// A machine of the project, or a class of devices alike.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// Its name.
    pub name: Text,
    /// The site it is at.
    pub site: Text,
    /// How many machines it is.
    pub instances: Instances,
}

impl Element for Machine {
    fn encode(&self) -> Value {
        crate::element::object(vec![
            ("name", self.name.encode()),
            ("site", self.site.encode()),
            ("instances", self.instances.encode()),
        ])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let machine = Self {
            name: members.take("name")?,
            site: members.take("site")?,
            instances: members.take("instances")?,
        };
        members.end()?;
        Ok(machine)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("machine", |definitions| {
            record(vec![
                ("name", Text::schema(definitions)),
                ("site", Text::schema(definitions)),
                ("instances", Instances::schema(definitions)),
            ])
        })
    }
}

/// How many machines an entry of the project is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Instances {
    /// One machine.
    One,
    /// A class of devices alike, each with its own host name.
    Many,
    /// A router pair: two machines built from one file, which provide its
    /// networks together (decision 0128).
    Pair,
}

impl Instances {
    /// Every value.
    pub const ALL: [Self; 3] = [Self::One, Self::Many, Self::Pair];

    /// The word it is written with: the configuration's own.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::One => "one",
            Self::Many => "many",
            Self::Pair => "pair",
        }
    }
}

impl Element for Instances {
    fn encode(&self) -> Value {
        Value::Text(self.word().to_owned())
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        word_of(value, at, &Self::ALL, Self::word)
    }

    fn schema(_: &mut Definitions) -> Value {
        enumeration(&Self::ALL.map(Self::word))
    }
}

/// The project's risk analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskAnalysis {
    /// The project's scale, the input its levels are weighed by.
    pub scale: Scale,
    /// Each machine's analysis.
    pub machines: List<MachineRisk>,
}

impl Element for RiskAnalysis {
    fn encode(&self) -> Value {
        crate::element::object(vec![
            ("scale", self.scale.encode()),
            ("machines", self.machines.encode()),
        ])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let analysis = Self {
            scale: members.take("scale")?,
            machines: members.take("machines")?,
        };
        members.end()?;
        Ok(analysis)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("risk_analysis", |definitions| {
            record(vec![
                ("scale", Scale::schema(definitions)),
                ("machines", List::<MachineRisk>::schema(definitions)),
            ])
        })
    }
}

/// How many depend on the project (Q-617).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scale {
    /// The people working from its sites.
    pub people: Count,
    /// Its machines.
    pub machines: Count,
    /// Its size class by Recommendation 2003/361/EC.
    pub tier: Tier,
}

impl Element for Scale {
    fn encode(&self) -> Value {
        crate::element::object(vec![
            ("people", self.people.encode()),
            ("machines", self.machines.encode()),
            ("tier", self.tier.encode()),
        ])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let scale = Self {
            people: members.take("people")?,
            machines: members.take("machines")?,
            tier: members.take("tier")?,
        };
        members.end()?;
        Ok(scale)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("scale", |definitions| {
            record(vec![
                ("people", Count::schema(definitions)),
                ("machines", Count::schema(definitions)),
                ("tier", Tier::schema(definitions)),
            ])
        })
    }
}

/// A size class of Recommendation 2003/361/EC, Annex, Article 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// Fewer than 10.
    Micro,
    /// Fewer than 50.
    Small,
    /// Fewer than 250.
    Medium,
    /// 250 or more.
    Large,
}

impl Tier {
    /// Every class, the smallest first.
    pub const ALL: [Self; 4] = [Self::Micro, Self::Small, Self::Medium, Self::Large];

    /// The word it is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Micro => "micro",
            Self::Small => "small",
            Self::Medium => "medium",
            Self::Large => "large",
        }
    }
}

impl Element for Tier {
    fn encode(&self) -> Value {
        Value::Text(self.word().to_owned())
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        word_of(value, at, &Self::ALL, Self::word)
    }

    fn schema(_: &mut Definitions) -> Value {
        enumeration(&Self::ALL.map(Self::word))
    }
}

/// A severity, by CVSS's words (decision 0154).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

impl Severity {
    /// Every severity, the least first.
    pub const ALL: [Self; 4] = [Self::Low, Self::Medium, Self::High, Self::Critical];

    /// The word it is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl Element for Severity {
    fn encode(&self) -> Value {
        Value::Text(self.word().to_owned())
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        word_of(value, at, &Self::ALL, Self::word)
    }

    fn schema(_: &mut Definitions) -> Value {
        enumeration(&Self::ALL.map(Self::word))
    }
}

/// One machine's risk analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineRisk {
    /// The machine.
    pub machine: Text,
    /// What is at stake on it.
    pub level: Severity,
    /// What the level is made of.
    pub factors: List<Factor>,
    /// The findings its configuration raises, or why there is none.
    pub findings: Listing<Finding>,
}

impl Element for MachineRisk {
    fn encode(&self) -> Value {
        crate::element::object(vec![
            ("machine", self.machine.encode()),
            ("level", self.level.encode()),
            ("factors", self.factors.encode()),
            ("findings", self.findings.encode()),
        ])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let risk = Self {
            machine: members.take("machine")?,
            level: members.take("level")?,
            factors: members.take("factors")?,
            findings: members.take("findings")?,
        };
        members.end()?;
        Ok(risk)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("machine_risk", |definitions| {
            record(vec![
                ("machine", Text::schema(definitions)),
                ("level", Severity::schema(definitions)),
                ("factors", List::<Factor>::schema(definitions)),
                ("findings", Listing::<Finding>::schema(definitions)),
            ])
        })
    }
}

/// One thing a machine's level is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Factor {
    /// What it is about.
    pub about: Text,
    /// How much it adds.
    pub weight: Count,
    /// Why, for this machine.
    pub why: Text,
}

impl Element for Factor {
    fn encode(&self) -> Value {
        crate::element::object(vec![
            ("about", self.about.encode()),
            ("weight", self.weight.encode()),
            ("why", self.why.encode()),
        ])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let factor = Self {
            about: members.take("about")?,
            weight: members.take("weight")?,
            why: members.take("why")?,
        };
        members.end()?;
        Ok(factor)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("factor", |definitions| {
            record(vec![
                ("about", Text::schema(definitions)),
                ("weight", Count::schema(definitions)),
                ("why", Text::schema(definitions)),
            ])
        })
    }
}

/// A finding a machine's configuration raises, by its catalogue entry
/// (decision 0154): its identifier and title, never its text, which may
/// name an account or an administrator (Q-489).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The catalogue's identifier.
    pub id: Text,
    /// The catalogue entry's title.
    pub title: Text,
    /// Its severity, where the risk analysis weighed it.
    pub severity: Applicability<Severity>,
    /// The configuration's answer to it.
    pub answer: Answer,
}

impl Element for Finding {
    fn encode(&self) -> Value {
        crate::element::object(vec![
            ("id", self.id.encode()),
            ("title", self.title.encode()),
            ("severity", self.severity.encode()),
            ("answer", self.answer.encode()),
        ])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let finding = Self {
            id: members.take("id")?,
            title: members.take("title")?,
            severity: members.take("severity")?,
            answer: members.take("answer")?,
        };
        members.end()?;
        Ok(finding)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("finding", |definitions| {
            record(vec![
                ("id", Text::schema(definitions)),
                ("title", Text::schema(definitions)),
                ("severity", Applicability::<Severity>::schema(definitions)),
                ("answer", Answer::schema(definitions)),
            ])
        })
    }
}

/// How the configuration answers a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Acknowledged (Q-225): by whom, until when, and where its reason
    /// stands.
    Acknowledged(Acknowledgement),
    /// Not acknowledged, and why it stands so.
    Unacknowledged(Text),
}

impl Element for Answer {
    fn encode(&self) -> Value {
        match self {
            Self::Acknowledged(given) => {
                crate::element::object(vec![("acknowledged", given.encode())])
            }
            Self::Unacknowledged(why) => {
                crate::element::object(vec![("unacknowledged", why.encode())])
            }
        }
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let (name, content, place) = variant(value, at)?;
        match name {
            "acknowledged" => Ok(Self::Acknowledged(Acknowledgement::decode(
                content, &place,
            )?)),
            "unacknowledged" => Ok(Self::Unacknowledged(Text::decode(content, &place)?)),
            _ => Err(wrong(at, "acknowledged or unacknowledged")),
        }
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("answer", |definitions| {
            choice(vec![
                ("acknowledged", Acknowledgement::schema(definitions)),
                ("unacknowledged", Text::schema(definitions)),
            ])
        })
    }
}

/// An acknowledgement as the document says it (the coordinator's ruling
/// of 2026-12-26 on review 1, item 4 (a)): who signed it, by the
/// identifier Q-489 admits, `Admin #n`; until when it answers; and where
/// its reason stands -- in the export's names annex (M14.33), never in the
/// document, for a reason is a person's own words and may name one. Which
/// finding it answers is the finding it is the answer of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acknowledgement {
    /// Each administrator who signed it, as `Admin #n`, or none with the
    /// reason.
    pub signers: Listing<Text>,
    /// Its last day, `YYYY-MM-DD`, or why it has none.
    pub until: Applicability<Text>,
    /// Where its reason stands.
    pub reason: Text,
}

impl Element for Acknowledgement {
    fn encode(&self) -> Value {
        crate::element::object(vec![
            ("signers", self.signers.encode()),
            ("until", self.until.encode()),
            ("reason", self.reason.encode()),
        ])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let acknowledgement = Self {
            signers: members.take("signers")?,
            until: members.take("until")?,
            reason: members.take("reason")?,
        };
        members.end()?;
        Ok(acknowledgement)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("acknowledgement", |definitions| {
            record(vec![
                ("signers", Listing::<Text>::schema(definitions)),
                ("until", Applicability::<Text>::schema(definitions)),
                ("reason", Text::schema(definitions)),
            ])
        })
    }
}

/// Each image's bill of materials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareInventory {
    /// The bills, a machine's each.
    pub bills: List<Bill>,
}

impl Element for SoftwareInventory {
    fn encode(&self) -> Value {
        crate::element::object(vec![("bills", self.bills.encode())])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let inventory = Self {
            bills: members.take("bills")?,
        };
        members.end()?;
        Ok(inventory)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("software_inventory", |definitions| {
            record(vec![("bills", List::<Bill>::schema(definitions))])
        })
    }
}

/// One image's bill of materials, as its build wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bill {
    /// The machine whose image it is.
    pub machine: Text,
    /// Its format and version: `CycloneDX 1.7`.
    pub format: Text,
    /// How many components it lists.
    pub components: Count,
    /// The SHA-512 of its file, in lower-case hexadecimal.
    pub sha512: Sha512,
}

impl Element for Bill {
    fn encode(&self) -> Value {
        crate::element::object(vec![
            ("machine", self.machine.encode()),
            ("format", self.format.encode()),
            ("components", self.components.encode()),
            ("sha512", self.sha512.encode()),
        ])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let bill = Self {
            machine: members.take("machine")?,
            format: members.take("format")?,
            components: members.take("components")?,
            sha512: members.take("sha512")?,
        };
        members.end()?;
        Ok(bill)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("bill", |definitions| {
            record(vec![
                ("machine", Text::schema(definitions)),
                ("format", Text::schema(definitions)),
                ("components", Count::schema(definitions)),
                ("sha512", Sha512::schema(definitions)),
            ])
        })
    }
}

/// Every claim the build carries into its test images.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestEvidence {
    /// Each machine's claims.
    pub machines: List<MachineClaims>,
}

impl Element for TestEvidence {
    fn encode(&self) -> Value {
        crate::element::object(vec![("machines", self.machines.encode())])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let evidence = Self {
            machines: members.take("machines")?,
        };
        members.end()?;
        Ok(evidence)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("test_evidence", |definitions| {
            record(vec![(
                "machines",
                List::<MachineClaims>::schema(definitions),
            )])
        })
    }
}

/// One machine's claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineClaims {
    /// The machine.
    pub machine: Text,
    /// Its claims, in the order its test image carries them.
    pub claims: List<Claim>,
}

impl Element for MachineClaims {
    fn encode(&self) -> Value {
        crate::element::object(vec![
            ("machine", self.machine.encode()),
            ("claims", self.claims.encode()),
        ])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let claims = Self {
            machine: members.take("machine")?,
            claims: members.take("claims")?,
        };
        members.end()?;
        Ok(claims)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("machine_claims", |definitions| {
            record(vec![
                ("machine", Text::schema(definitions)),
                ("claims", List::<Claim>::schema(definitions)),
            ])
        })
    }
}

/// A claim the configuration makes of a machine, and how a test breaks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// Its identifier.
    pub id: Text,
    /// The level of the test hierarchy it is tested at, 1 to 4.
    pub level: Level,
    /// How a test breaks it, to see the claim fail.
    pub breaker: Breaker,
}

impl Element for Claim {
    fn encode(&self) -> Value {
        crate::element::object(vec![
            ("id", self.id.encode()),
            ("level", self.level.encode()),
            ("breaker", self.breaker.encode()),
        ])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let claim = Self {
            id: members.take("id")?,
            level: members.take("level")?,
            breaker: members.take("breaker")?,
        };
        members.end()?;
        Ok(claim)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("claim", |definitions| {
            record(vec![
                ("id", Text::schema(definitions)),
                ("level", Level::schema(definitions)),
                ("breaker", Breaker::schema(definitions)),
            ])
        })
    }
}

/// How a test breaks a claim, each way with its words for a reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Breaker {
    /// By the breaker every claim of its kind has.
    OfItsKind(Text),
    /// By commands of its own, which break it and mend it again.
    Commands(Text),
    /// It cannot be broken, and why.
    Unbreakable(Text),
}

impl Element for Breaker {
    fn encode(&self) -> Value {
        match self {
            Self::OfItsKind(said) => crate::element::object(vec![("of_its_kind", said.encode())]),
            Self::Commands(said) => crate::element::object(vec![("commands", said.encode())]),
            Self::Unbreakable(why) => crate::element::object(vec![("unbreakable", why.encode())]),
        }
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let (name, content, place) = variant(value, at)?;
        match name {
            "of_its_kind" => Ok(Self::OfItsKind(Text::decode(content, &place)?)),
            "commands" => Ok(Self::Commands(Text::decode(content, &place)?)),
            "unbreakable" => Ok(Self::Unbreakable(Text::decode(content, &place)?)),
            _ => Err(wrong(at, "of_its_kind, commands or unbreakable")),
        }
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("breaker", |definitions| {
            choice(vec![
                ("of_its_kind", Text::schema(definitions)),
                ("commands", Text::schema(definitions)),
                ("unbreakable", Text::schema(definitions)),
            ])
        })
    }
}

/// Whom to reach in an emergency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergencyContacts {
    /// The contacts, in the project's order.
    pub contacts: List<Contact>,
}

impl Element for EmergencyContacts {
    fn encode(&self) -> Value {
        crate::element::object(vec![("contacts", self.contacts.encode())])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let contacts = Self {
            contacts: members.take("contacts")?,
        };
        members.end()?;
        Ok(contacts)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("emergency_contacts", |definitions| {
            record(vec![("contacts", List::<Contact>::schema(definitions))])
        })
    }
}

/// One contact: a duty, never a person's name (Q-489), and how it is
/// reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    /// The duty whoever answers holds.
    pub duty: Text,
    /// How it is reached.
    pub reach: List<Reach>,
}

impl Element for Contact {
    fn encode(&self) -> Value {
        crate::element::object(vec![
            ("duty", self.duty.encode()),
            ("reach", self.reach.encode()),
        ])
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let mut members = Members::of(value, at)?;
        let contact = Self {
            duty: members.take("duty")?,
            reach: members.take("reach")?,
        };
        members.end()?;
        Ok(contact)
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("contact", |definitions| {
            record(vec![
                ("duty", Text::schema(definitions)),
                ("reach", List::<Reach>::schema(definitions)),
            ])
        })
    }
}

/// A way to reach a contact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// A telephone number, ITU-T E.164.
    Phone(Text),
    /// A mail address, RFC 5322.
    Mail(Text),
}

impl Element for Reach {
    fn encode(&self) -> Value {
        match self {
            Self::Phone(number) => crate::element::object(vec![("phone", number.encode())]),
            Self::Mail(address) => crate::element::object(vec![("mail", address.encode())]),
        }
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let (name, content, place) = variant(value, at)?;
        match name {
            "phone" => Ok(Self::Phone(Text::decode(content, &place)?)),
            "mail" => Ok(Self::Mail(Text::decode(content, &place)?)),
            _ => Err(wrong(at, "phone or mail")),
        }
    }

    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("reach", |definitions| {
            choice(vec![
                ("phone", Text::schema(definitions)),
                ("mail", Text::schema(definitions)),
            ])
        })
    }
}
