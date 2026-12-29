// SPDX-License-Identifier: Apache-2.0

//! The release document's model, `atomos.doc/1`: the document control and
//! the parts whose sources atomos builds today, each part present with its
//! content or not applicable with its reason (decision 0314, the design's
//! table of contents in `docs/planning/the-release-document.md` §3).
//!
//! The protection matrix (chapter 10, added 2026-12-29, roadmap M14.66) is
//! each machine's as its image is bound, typed from the one matrix
//! `atomos protection show` says: every cell present by a claim names it
//! as the test evidence lists it.
//!
//! A part whose source is not built has no type here: the document never
//! states as present what is not built, and it carries no list of what is
//! planned (decision 0314 §1). The parts of the ledger (LED), the key
//! register (KEY), the device directory (DIR) and the plane's observations
//! (OBS) are each a variant of [`Part`] their own block adds, beside its
//! collector; the observed part (Q-358)
//! is a member of [`Document`] the observations' block adds with its
//! digest.
//!
//! **Pseudonymous by default** (Q-489): the model holds roles, machine
//! names and duties -- no administrator's name (each is `Admin #n`), no
//! account's (each is `account-<n>`), no finding's free text and no
//! acknowledgement's reason, which may name either. What it takes as
//! written is what the project writes for it: an emergency contact's
//! telephone number and mail address, which `atomos validate` warns of
//! where a mailbox reads like a person's name, and the names of machines,
//! `WireGuard` peers, networks and links, and what a flow of the protection
//! matrix goes toward -- its addresses and ports --, which an operator
//! chooses. A name of these that an account has too stays as written: only
//! a claim of a kind that names an account gives it by its place.

use atomos_json::Value;
use atomos_json::canonical;
use serde::de::{self, Unexpected};
use serde::ser::SerializeStruct as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::element::{
    Applicability, Definitions, Element, List, Listing, Text, choice, enumeration, record,
};
use crate::scalar::{Count, Language, Level, SecurityLevel, Sha512, TargetSecurityLevel};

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
    ///
    /// # Errors
    ///
    /// As [`Document::canonical`].
    pub fn design_digest(&self) -> Result<[u8; 64], canonical::Error> {
        canonical::to_vec(&self.design)
            .map(|text| atomos_cryptography::digest::content_sha512(&text))
    }

    /// The model's canonical JSON (RFC 8785): `model.json`'s bytes.
    ///
    /// # Errors
    ///
    /// [`canonical::Error`] where the canonical form holds no text of it,
    /// which a model of integers and strings alone never meets.
    pub fn canonical(&self) -> Result<String, canonical::Error> {
        canonical::to_string(self)
    }
}

impl Serialize for Document {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut record = serializer.serialize_struct("Document", 2)?;
        record.serialize_field("schema", SCHEMA)?;
        record.serialize_field("design", &self.design)?;
        record.end()
    }
}

/// A model as it is read: the schema's identifier beside the design, which
/// [`Document`] holds as its type.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Model {
    /// The identifier of the schema the model says it is of.
    schema: String,
    /// The design part.
    design: Design,
}

impl<'de> Deserialize<'de> for Document {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let Model { schema, design } = Model::deserialize(deserializer)?;
        if schema != SCHEMA {
            return Err(de::Error::invalid_value(Unexpected::Str(&schema), &SCHEMA));
        }
        Ok(Self { design })
    }
}

impl Element for Document {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("document", |definitions| {
            record(vec![
                (
                    "schema",
                    crate::element::object(vec![("const", Value::from(SCHEMA))]),
                ),
                ("design", Design::schema(definitions)),
            ])
        })
    }
}

/// The design part: the document control and every part that applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Design {
    /// Whose document it is and what it is of.
    pub control: Control,
    /// The parts, each once, in the table of contents' order.
    pub parts: Parts,
}

impl Element for Design {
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    /// Chapter 4, the system context: the sites and machines in scope (CFG).
    SystemContext(Applicability<SystemContext>),
    /// Chapter 10, the protection matrix: each machine's flows, per network
    /// and flow class, and what each layer is for each (ANA, Q-494, roadmap
    /// M5.69).
    ProtectionMatrix(Applicability<ProtectionMatrix>),
    /// Chapter 25, the risk analysis: the project's scale, each machine's
    /// level and its findings with their answers (ANA, decision 0154).
    RiskAnalysis(Applicability<RiskAnalysis>),
    /// Chapter 26, the compliance mappings: each framework's requirements
    /// and how atomos stands to them, the security level each zone is
    /// capable of, and the GDPR's measures as a view (MAP, decision 0088).
    ComplianceMappings(Applicability<ComplianceMappings>),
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
    pub const WORDS: [&str; 7] = [
        "system_context",
        "protection_matrix",
        "risk_analysis",
        "compliance_mappings",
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
            Self::ProtectionMatrix(_) => 1,
            Self::RiskAnalysis(_) => 2,
            Self::ComplianceMappings(_) => 3,
            Self::SoftwareInventory(_) => 4,
            Self::TestEvidence(_) => 5,
            Self::EmergencyContacts(_) => 6,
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

impl Serialize for Parts {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Parts {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(List::deserialize(deserializer)?).map_err(de::Error::custom)
    }
}

impl Element for Parts {
    fn schema(definitions: &mut Definitions) -> Value {
        // The order and the once are the type's and the reader's: JSON
        // Schema's `uniqueItems` compares whole values, not their kinds.
        List::<Part>::schema(definitions)
    }
}

impl Element for Part {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("part", |definitions| {
            choice(vec![
                (
                    "system_context",
                    Applicability::<SystemContext>::schema(definitions),
                ),
                (
                    "protection_matrix",
                    Applicability::<ProtectionMatrix>::schema(definitions),
                ),
                (
                    "risk_analysis",
                    Applicability::<RiskAnalysis>::schema(definitions),
                ),
                (
                    "compliance_mappings",
                    Applicability::<ComplianceMappings>::schema(definitions),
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemContext {
    /// Every site, as the project declares them.
    pub sites: List<Site>,
    /// Every machine, as the project declares them.
    pub machines: List<Machine>,
}

impl Element for SystemContext {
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    /// Its name.
    pub name: Text,
    /// The timezone of its machines' clocks, an IANA name.
    pub timezone: Text,
    /// How many people work from it.
    pub people: Count,
}

impl Element for Site {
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Machine {
    /// Its name.
    pub name: Text,
    /// The site it is at.
    pub site: Text,
    /// How many machines it is.
    pub instances: Instances,
}

impl Element for Machine {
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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
    fn schema(_: &mut Definitions) -> Value {
        enumeration(&Self::ALL.map(Self::word))
    }
}

/// Each machine's protection matrix (Q-494, research network-isolation
/// §7): for every flow through the networks it runs or stands on, each
/// layer the flow's class requires and what that layer is -- present by a
/// claim, absent by design, another machine's, known at run time, not
/// built yet, or a gap a weakening opens -- the matrix `atomos protection
/// show` says, typed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectionMatrix {
    /// Each machine's matrix, in the project's order.
    pub machines: List<MachineProtection>,
}

impl Element for ProtectionMatrix {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("protection_matrix", |definitions| {
            record(vec![(
                "machines",
                List::<MachineProtection>::schema(definitions),
            )])
        })
    }
}

/// One machine's protection matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineProtection {
    /// The machine.
    pub machine: Text,
    /// Its flows, its networks in its configuration's order and then its
    /// links; or, where no flow passes a network of its, why.
    pub flows: Listing<Flow>,
}

impl Element for MachineProtection {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("machine_protection", |definitions| {
            record(vec![
                ("machine", Text::schema(definitions)),
                ("flows", Listing::<Flow>::schema(definitions)),
            ])
        })
    }
}

/// One flow of a class through a network: a row of the matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    /// Its class.
    pub class: FlowClass,
    /// The network it starts on or arrives by; for a link between two
    /// sites, the link.
    pub network: Text,
    /// What it goes toward.
    pub toward: Text,
    /// Each layer its class asks for, as the machine's matrix gives them,
    /// and what that layer is for it.
    pub cells: List<ProtectionCell>,
}

impl Element for Flow {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("flow", |definitions| {
            record(vec![
                ("class", FlowClass::schema(definitions)),
                ("network", Text::schema(definitions)),
                ("toward", Text::schema(definitions)),
                ("cells", List::<ProtectionCell>::schema(definitions)),
            ])
        })
    }
}

/// A class of flow, research network-isolation §7.1's C1 to C14.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowClass {
    /// C1: a client to another client of the same network, which no
    /// opening allows.
    ClientToClient,
    /// C2: a client to a server of the same network, on what the server
    /// opens there.
    ClientToServer,
    /// C3: an atomos server to another on the same network, by a direct
    /// path.
    ServerToServer,
    /// C4: one network to another, along a declared route.
    Routed,
    /// C5: one network to another, which no route allows.
    Unrouted,
    /// C6: an internal network to the internet.
    Outbound,
    /// C7: the internet to a service it is let reach.
    Inbound,
    /// C8: the internet to anything else.
    Unsolicited,
    /// C9: a client to what its network's provider opens to it.
    ProviderOpening,
    /// C10: a client to anything else of its provider's.
    ProviderClosed,
    /// C11: abuse of the link's control plane.
    ControlPlane,
    /// C12: discovery, mDNS and SSDP.
    Discovery,
    /// C13: a `WireGuard` peer to the networks it reaches.
    Tunnel,
    /// C14: a link between two sites.
    SiteLink,
}

impl FlowClass {
    /// Every class, in §7.1's order.
    pub const ALL: [Self; 14] = [
        Self::ClientToClient,
        Self::ClientToServer,
        Self::ServerToServer,
        Self::Routed,
        Self::Unrouted,
        Self::Outbound,
        Self::Inbound,
        Self::Unsolicited,
        Self::ProviderOpening,
        Self::ProviderClosed,
        Self::ControlPlane,
        Self::Discovery,
        Self::Tunnel,
        Self::SiteLink,
    ];

    /// The word it is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::ClientToClient => "client_to_client",
            Self::ClientToServer => "client_to_server",
            Self::ServerToServer => "server_to_server",
            Self::Routed => "routed",
            Self::Unrouted => "unrouted",
            Self::Outbound => "outbound",
            Self::Inbound => "inbound",
            Self::Unsolicited => "unsolicited",
            Self::ProviderOpening => "provider_opening",
            Self::ProviderClosed => "provider_closed",
            Self::ControlPlane => "control_plane",
            Self::Discovery => "discovery",
            Self::Tunnel => "tunnel",
            Self::SiteLink => "site_link",
        }
    }
}

impl Element for FlowClass {
    fn schema(_: &mut Definitions) -> Value {
        enumeration(&Self::ALL.map(Self::word))
    }
}

/// One cell of the matrix: a layer, and what it is for the flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectionCell {
    /// The layer.
    pub layer: ProtectionLayer,
    /// What it is for the flow.
    pub kind: CellKind,
}

impl Element for ProtectionCell {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("protection_cell", |definitions| {
            record(vec![
                ("layer", ProtectionLayer::schema(definitions)),
                ("kind", CellKind::schema(definitions)),
            ])
        })
    }
}

/// A protection layer that acts on a flow through a network, research
/// network-isolation §7.1's columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionLayer {
    /// Who may attach: a device on a port, a peer of a tunnel by its key.
    Admission,
    /// The clients of one network kept apart.
    Isolation,
    /// The firewall's decision.
    Firewall,
    /// The addresses the firewall drops and the names the resolver refuses
    /// by the threat feeds.
    ThreatLists,
    /// The XDP ingress program on the port, dropping before the stack.
    IngressProgram,
    /// An intrusion detection system on the networks a router serves.
    IntrusionDetection,
    /// A decoy address on every internal network.
    Decoys,
    /// The limits per source, the connection ceilings, a route's rate.
    RateLimits,
    /// The destination machine's own input chain.
    DestinationHost,
}

impl ProtectionLayer {
    /// Every layer, in the matrix's order.
    pub const ALL: [Self; 9] = [
        Self::Admission,
        Self::Isolation,
        Self::Firewall,
        Self::ThreatLists,
        Self::IngressProgram,
        Self::IntrusionDetection,
        Self::Decoys,
        Self::RateLimits,
        Self::DestinationHost,
    ];

    /// The word it is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Admission => "admission",
            Self::Isolation => "isolation",
            Self::Firewall => "firewall",
            Self::ThreatLists => "threat_lists",
            Self::IngressProgram => "ingress_program",
            Self::IntrusionDetection => "intrusion_detection",
            Self::Decoys => "decoys",
            Self::RateLimits => "rate_limits",
            Self::DestinationHost => "destination_host",
        }
    }
}

impl Element for ProtectionLayer {
    fn schema(_: &mut Definitions) -> Value {
        enumeration(&Self::ALL.map(Self::word))
    }
}

/// What a layer is for a flow (research network-isolation §7.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CellKind {
    /// The layer acts, held by one claim on the running machine.
    Present(Presence),
    /// The layer is absent from the flow by design, for this reason.
    AbsentByDesign(Text),
    /// Another machine's, which holds it in its own matrix: the machine by
    /// its name where the matrix knows it, or which one it is -- the
    /// network's provider, the destination machine -- where the matrix of
    /// this machine cannot name it.
    OtherMachine(Text),
    /// Known only at run time: the roadmap row that judges it there.
    AtRunTime(Text),
    /// Not built yet: the roadmap row that builds it.
    NotBuilt(Text),
    /// Opened by a weakening the configuration writes, said by its one
    /// finding (decision 0154).
    Gap(Gap),
}

impl Element for CellKind {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("cell_kind", |definitions| {
            choice(vec![
                ("present", Presence::schema(definitions)),
                ("absent_by_design", Text::schema(definitions)),
                ("other_machine", Text::schema(definitions)),
                ("at_run_time", Text::schema(definitions)),
                ("not_built", Text::schema(definitions)),
                ("gap", Gap::schema(definitions)),
            ])
        })
    }
}

/// A layer that acts on a flow: by what, and the claim -- with its
/// breaker, in the test evidence -- that holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Presence {
    /// What acts, as a person names it.
    pub mechanism: Text,
    /// The claim that holds it, its identifier as the test evidence lists
    /// it.
    pub claim: Text,
}

impl Element for Presence {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("presence", |definitions| {
            record(vec![
                ("mechanism", Text::schema(definitions)),
                ("claim", Text::schema(definitions)),
            ])
        })
    }
}

/// A gap a weakening opens: the finding that says it, by its catalogue
/// identifier, and what it is raised for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gap {
    /// The finding's catalogue identifier.
    pub finding: Text,
    /// What the finding is raised for, or why it names nothing: one raised
    /// for the machine as a whole.
    pub subject: Applicability<Text>,
}

impl Element for Gap {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("gap", |definitions| {
            record(vec![
                ("finding", Text::schema(definitions)),
                ("subject", Applicability::<Text>::schema(definitions)),
            ])
        })
    }
}

/// The project's risk analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskAnalysis {
    /// The project's scale, the input its levels are weighed by.
    pub scale: Scale,
    /// Each machine's analysis.
    pub machines: List<MachineRisk>,
}

impl Element for RiskAnalysis {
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scale {
    /// The people working from its sites.
    pub people: Count,
    /// Its machines.
    pub machines: Count,
    /// Its size class by Recommendation 2003/361/EC.
    pub tier: Tier,
}

impl Element for Scale {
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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
    fn schema(_: &mut Definitions) -> Value {
        enumeration(&Self::ALL.map(Self::word))
    }
}

/// A severity, by CVSS's words (decision 0154).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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
    fn schema(_: &mut Definitions) -> Value {
        enumeration(&Self::ALL.map(Self::word))
    }
}

/// One machine's risk analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Factor {
    /// What it is about.
    pub about: Text,
    /// How much it adds.
    pub weight: Count,
    /// Why, for this machine.
    pub why: Text,
}

impl Element for Factor {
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    /// Acknowledged (Q-225): by whom, until when, and where its reason
    /// stands.
    Acknowledged(Acknowledgement),
    /// Not acknowledged, and why it stands so.
    Unacknowledged(Text),
}

impl Element for Answer {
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// The compliance mappings of the project's version: every framework's
/// requirements and how atomos stands to each, the security level each of
/// the project's zones is capable of beside the one its asset owner set,
/// and the GDPR's technical measures as a view of Annex A's rows -- the one
/// data set of `atomos-compliance` (decision 0088), rendered for the
/// project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComplianceMappings {
    /// Each framework's mapping, in the data set's order.
    pub frameworks: List<FrameworkMapping>,
    /// Each zone's security levels by IEC 62443-3-3, or why the project has
    /// none.
    pub zones: Listing<Zone>,
    /// The points of the GDPR's Article 32(1), each by the controls of
    /// Annex A that answer it.
    pub privacy: List<PrivacyMeasure>,
}

impl Element for ComplianceMappings {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("compliance_mappings", |definitions| {
            record(vec![
                ("frameworks", List::<FrameworkMapping>::schema(definitions)),
                ("zones", Listing::<Zone>::schema(definitions)),
                ("privacy", List::<PrivacyMeasure>::schema(definitions)),
            ])
        })
    }
}

/// One framework's requirements, each with how atomos stands to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrameworkMapping {
    /// The framework, as a reader knows it.
    pub framework: Text,
    /// How its requirements were read to map them.
    pub reading: Reading,
    /// Its requirements, a row each, in its own order.
    pub rows: List<MappingRow>,
}

impl Element for FrameworkMapping {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("framework_mapping", |definitions| {
            record(vec![
                ("framework", Text::schema(definitions)),
                ("reading", Reading::schema(definitions)),
                ("rows", List::<MappingRow>::schema(definitions)),
            ])
        })
    }
}

/// How a framework's requirements were read to map them (decision 0088).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reading {
    /// By each requirement's text.
    Text,
    /// By each requirement's title alone: its text is paid, and a row says
    /// what atomos does toward the title, not a reading of the clause.
    TitleOnly,
}

impl Reading {
    /// Every value.
    pub const ALL: [Self; 2] = [Self::Text, Self::TitleOnly];

    /// The word it is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::TitleOnly => "title_only",
        }
    }
}

impl Element for Reading {
    fn schema(_: &mut Definitions) -> Value {
        enumeration(&Self::ALL.map(Self::word))
    }
}

/// One requirement and how atomos stands to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappingRow {
    /// The identifier its framework gives it: `8.24`, `SR 5.1`.
    pub id: Text,
    /// Its title as the data set holds it -- the published one for ISO/IEC's
    /// and IEC's requirements, atomos's short name for NIS2's measures -- or
    /// why the document holds none.
    pub title: Applicability<Text>,
    /// The national law's points that transpose it -- `§ 30 (2) no. 1
    /// BSIG` for NIS2's 21(2)(a) -- or why none is named.
    pub transposed_by: Listing<Text>,
    /// How atomos stands to it.
    pub standing: Standing,
}

impl Element for MappingRow {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("mapping_row", |definitions| {
            record(vec![
                ("id", Text::schema(definitions)),
                ("title", Applicability::<Text>::schema(definitions)),
                ("transposed_by", Listing::<Text>::schema(definitions)),
                ("standing", Standing::schema(definitions)),
            ])
        })
    }
}

/// How atomos stands to a requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    /// atomos carries it whole.
    Implemented(Carried),
    /// atomos carries part of it, and the rest is a gap.
    Partial(PartlyCarried),
    /// The operator's organisation answers it, with what atomos supplies,
    /// or why it supplies nothing.
    Organisational(Applicability<Carried>),
    /// It does not apply to what atomos is, and why.
    NotApplicable(Text),
}

impl Element for Standing {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("standing", |definitions| {
            choice(vec![
                ("implemented", Carried::schema(definitions)),
                ("partial", PartlyCarried::schema(definitions)),
                (
                    "organisational",
                    Applicability::<Carried>::schema(definitions),
                ),
                ("not_applicable", Text::schema(definitions)),
            ])
        })
    }
}

/// What atomos carries of a requirement, or supplies to it: how, and by
/// what.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Carried {
    /// How, in atomos's words.
    pub how: Text,
    /// What carries it, or why nothing is named.
    pub by: Listing<Carrier>,
}

impl Element for Carried {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("carried", |definitions| {
            record(vec![
                ("how", Text::schema(definitions)),
                ("by", Listing::<Carrier>::schema(definitions)),
            ])
        })
    }
}

/// What atomos carries of a requirement in part, and the gap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartlyCarried {
    /// What it carries.
    pub carried: Carried,
    /// What is missing, in atomos's words.
    pub gap: Text,
    /// The rows of the roadmap that close the gap, or why none is named.
    pub closed_by: Listing<Text>,
}

impl Element for PartlyCarried {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("partly_carried", |definitions| {
            record(vec![
                ("carried", Carried::schema(definitions)),
                ("gap", Text::schema(definitions)),
                ("closed_by", Listing::<Text>::schema(definitions)),
            ])
        })
    }
}

/// One thing that carries a requirement, by its kind (decision 0088: the
/// decision, the rule, the code and the test) and the claims a machine is
/// held to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Carrier {
    /// A decision of atomos's, by its four digits: `0309`.
    Decision(Text),
    /// A requirement of atomos's specification: `REQ-FIREWALL-3`.
    Rule(Text),
    /// A crate of atomos's: `atomos-ruleset`.
    Code(Text),
    /// A test, by the name a run of tests knows it by.
    Test(Text),
    /// The stem of a claim a built machine is held to: `firewall:port/`.
    Claim(Text),
}

impl Element for Carrier {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("carrier", |definitions| {
            choice(vec![
                ("decision", Text::schema(definitions)),
                ("rule", Text::schema(definitions)),
                ("code", Text::schema(definitions)),
                ("test", Text::schema(definitions)),
                ("claim", Text::schema(definitions)),
            ])
        })
    }
}

/// A zone of the project -- one of its networks -- and its security levels
/// by IEC 62443-3-3: those of the project's machines on it and of its
/// boundary, a device of another maker on it counted neither for nor
/// against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Zone {
    /// The network, by its name.
    pub network: Text,
    /// The level it is capable of for each foundational requirement (SL-C).
    pub capability: Capability,
    /// The level its asset owner set for it (SL-T), or why none is.
    pub target: Applicability<TargetSecurityLevel>,
    /// Each foundational requirement whose level is below the target, or
    /// why none is.
    pub short_of: Listing<Shortfall>,
}

impl Element for Zone {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("zone", |definitions| {
            record(vec![
                ("network", Text::schema(definitions)),
                ("capability", Capability::schema(definitions)),
                (
                    "target",
                    Applicability::<TargetSecurityLevel>::schema(definitions),
                ),
                ("short_of", Listing::<Shortfall>::schema(definitions)),
            ])
        })
    }
}

/// The security level a zone is capable of for each of IEC 62443-3-3's
/// seven foundational requirements: one each, by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    /// FR 1.
    pub identification_and_authentication_control: SecurityLevel,
    /// FR 2.
    pub use_control: SecurityLevel,
    /// FR 3.
    pub system_integrity: SecurityLevel,
    /// FR 4.
    pub data_confidentiality: SecurityLevel,
    /// FR 5.
    pub restricted_data_flow: SecurityLevel,
    /// FR 6.
    pub timely_response_to_events: SecurityLevel,
    /// FR 7.
    pub resource_availability: SecurityLevel,
}

impl Element for Capability {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("capability", |definitions| {
            record(
                Foundational::ALL
                    .iter()
                    .map(|foundational| (foundational.word(), SecurityLevel::schema(definitions)))
                    .collect(),
            )
        })
    }
}

/// A foundational requirement of IEC 62443-3-3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Foundational {
    /// FR 1.
    IdentificationAndAuthenticationControl,
    /// FR 2.
    UseControl,
    /// FR 3.
    SystemIntegrity,
    /// FR 4.
    DataConfidentiality,
    /// FR 5.
    RestrictedDataFlow,
    /// FR 6.
    TimelyResponseToEvents,
    /// FR 7.
    ResourceAvailability,
}

impl Foundational {
    /// Every foundational requirement, FR 1 to FR 7.
    pub const ALL: [Self; 7] = [
        Self::IdentificationAndAuthenticationControl,
        Self::UseControl,
        Self::SystemIntegrity,
        Self::DataConfidentiality,
        Self::RestrictedDataFlow,
        Self::TimelyResponseToEvents,
        Self::ResourceAvailability,
    ];

    /// The word it is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::IdentificationAndAuthenticationControl => {
                "identification_and_authentication_control"
            }
            Self::UseControl => "use_control",
            Self::SystemIntegrity => "system_integrity",
            Self::DataConfidentiality => "data_confidentiality",
            Self::RestrictedDataFlow => "restricted_data_flow",
            Self::TimelyResponseToEvents => "timely_response_to_events",
            Self::ResourceAvailability => "resource_availability",
        }
    }
}

impl Element for Foundational {
    fn schema(_: &mut Definitions) -> Value {
        enumeration(&Self::ALL.map(Self::word))
    }
}

/// A foundational requirement a zone is capable of less than its target
/// for: its level, and the system requirements that hold it there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shortfall {
    /// The foundational requirement.
    pub requirement: Foundational,
    /// The level the zone is capable of for it.
    pub level: SecurityLevel,
    /// Its system requirements the zone is capable of less than the target
    /// for: `SR 1.7`.
    pub held_by: List<Text>,
}

impl Element for Shortfall {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("shortfall", |definitions| {
            record(vec![
                ("requirement", Foundational::schema(definitions)),
                ("level", SecurityLevel::schema(definitions)),
                ("held_by", List::<Text>::schema(definitions)),
            ])
        })
    }
}

/// A point of the GDPR's Article 32(1) and the controls of Annex A that
/// answer it: a view of their rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyMeasure {
    /// The point: `32(1)(a)`.
    pub point: Text,
    /// Its short name.
    pub title: Text,
    /// The controls of Annex A whose rows answer it: `8.24`.
    pub controls: List<Text>,
}

impl Element for PrivacyMeasure {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("privacy_measure", |definitions| {
            record(vec![
                ("point", Text::schema(definitions)),
                ("title", Text::schema(definitions)),
                ("controls", List::<Text>::schema(definitions)),
            ])
        })
    }
}

/// Each image's bill of materials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoftwareInventory {
    /// The bills, a machine's each.
    pub bills: List<Bill>,
}

impl Element for SoftwareInventory {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("software_inventory", |definitions| {
            record(vec![("bills", List::<Bill>::schema(definitions))])
        })
    }
}

/// One image's bill of materials, as its build wrote it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestEvidence {
    /// Each machine's claims.
    pub machines: List<MachineClaims>,
}

impl Element for TestEvidence {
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineClaims {
    /// The machine.
    pub machine: Text,
    /// Its claims, in the order its test image carries them.
    pub claims: List<Claim>,
}

impl Element for MachineClaims {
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    /// Its identifier.
    pub id: Text,
    /// The level of the test hierarchy it is tested at, 1 to 4.
    pub level: Level,
    /// How a test breaks it, to see the claim fail.
    pub breaker: Breaker,
}

impl Element for Claim {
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Breaker {
    /// By the breaker every claim of its kind has.
    OfItsKind(Text),
    /// By commands of its own, which break it and mend it again.
    Commands(Text),
    /// It cannot be broken, and why.
    Unbreakable(Text),
}

impl Element for Breaker {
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyContacts {
    /// The contacts, in the project's order.
    pub contacts: List<Contact>,
}

impl Element for EmergencyContacts {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("emergency_contacts", |definitions| {
            record(vec![("contacts", List::<Contact>::schema(definitions))])
        })
    }
}

/// One contact: a duty, never a person's name (Q-489), and how it is
/// reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contact {
    /// The duty whoever answers holds.
    pub duty: Text,
    /// How it is reached.
    pub reach: List<Reach>,
}

impl Element for Contact {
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    /// A telephone number, ITU-T E.164.
    Phone(Text),
    /// A mail address, RFC 5322.
    Mail(Text),
}

impl Element for Reach {
    fn schema(definitions: &mut Definitions) -> Value {
        definitions.reference("reach", |definitions| {
            choice(vec![
                ("phone", Text::schema(definitions)),
                ("mail", Text::schema(definitions)),
            ])
        })
    }
}
