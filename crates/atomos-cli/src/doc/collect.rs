// SPDX-License-Identifier: Apache-2.0

//! The release document's collectors (decision 0314, the design's §2 and
//! §9): each a function from its source to its part of the model --
//! the project's metadata (DOC) to the document control, the resolved
//! configuration (CFG) to the system context, each machine's protection
//! matrix (ANA, Q-494) to chapter 10, the risk analysis and its
//! findings (ANA, decision 0154) to chapter 25, each image's bill of
//! materials (SBOM) to chapter 28, the claims and breakers the build
//! carries (TST) to chapter 30, and the project's emergency contacts (DOC)
//! to chapter 32's.
//!
//! **Pseudonymous by default** (Q-489): nothing here takes an
//! administrator, an account's name, a finding's text or an
//! acknowledgement's reason, which may name either; a claim that names an
//! account names it as `account-<n>`, its place among the machine's
//! accounts. A contact is taken by its duty, which `atomos validate` warns
//! of where it, or its mail address, looks like a person's name.
//!
//! The ledger's, the key register's, the device directory's, the plane's
//! observations' and the compliance mappings' collectors join here with
//! their sources (LED, KEY, DIR, OBS, MAP), each with its part in
//! `atomos-doc-model`.

use std::collections::BTreeMap;

use atomos_catalogue::Kind;
use atomos_config::expectations::{Breaker, Claimed, Guarded, Level};
use atomos_config::project::{EmergencyContact, Entry, Instances, Project};
use atomos_config::protection::Layer;
use atomos_config::protection::matrix::{Cell, Class, Matrix, Row};
use atomos_config::schema::Config;
use atomos_config::warnings::Warning;
use atomos_doc_model::{
    Answer, Applicability, CellKind, Claim, Contact, Control, Count, Design, Document,
    EmergencyContacts, Factor, Finding, Flow, FlowClass, Gap, Language, List, Listing, Machine,
    MachineClaims, MachineProtection, MachineRisk, Part, Parts, Presence, ProtectionCell,
    ProtectionLayer, ProtectionMatrix, Reach, RiskAnalysis, Scale, ServiceExposure, Severity,
    Sha512, Site, SoftwareInventory, SystemContext, TestEvidence, Text, Tier,
};
use atomos_error::{Context as _, Error};
use atomos_json::canonical::Integer;

use crate::claiming::Bindable;

/// The sources the document is collected from.
pub(crate) struct Sources<'a> {
    /// The project's file, read.
    pub(crate) project: &'a Project,
    /// Every machine of it, in the project's order, bound
    /// ([`crate::claiming::bound`]), with its claims derived once of it as
    /// bound -- for its findings and its claims alike -- and its protection
    /// matrix read off those claims.
    pub(crate) machines: &'a [(Assembled, Matrix)],
    /// The bills of materials named.
    pub(crate) bills: &'a [Bill],
}

/// A bill of materials, read.
pub(crate) struct Bill {
    /// The file it was read from, as the command names it.
    pub(crate) file: String,
    /// The SHA-512 of its bytes, in lower-case hexadecimal.
    pub(crate) sha512: String,
    /// What it says.
    pub(crate) document: atomos_security_documents::cyclonedx::Document,
}

/// A machine of the project as the document reads it: assembled with the
/// project's others, then bound by [`crate::claiming::bound`] as a build
/// given no `--keys` or settings file binds it, so that what chapters 10
/// and 30 say of it is what its image carries.
pub(crate) struct Assembled {
    /// Its name, its entry's.
    pub(crate) name: String,
    /// Its configuration, with its claims.
    pub(crate) config: Claimed,
    /// What the binding says of the SSH host certificate kept for it where
    /// it ends soon (Q-485): a finding of its risk analysis.
    pub(crate) lagging: Vec<Warning>,
}

impl Bindable for Assembled {
    fn config(&mut self) -> &mut Claimed {
        &mut self.config
    }

    fn lagging(&mut self, said: Vec<Warning>) {
        self.lagging = said;
    }
}

/// The document of `sources`: the document control and every part whose
/// source is there, in the table of contents' order.
pub(crate) fn document(sources: &Sources) -> Result<Document, Error> {
    let mut parts = vec![
        system_context(sources.project)?,
        protection_matrix(sources.machines)?,
        risk_analysis(sources.machines, &administrators(sources.project))?,
    ];
    parts.extend(software_inventory(sources.bills, sources.machines)?);
    parts.push(test_evidence(sources.machines)?);
    parts.push(emergency_contacts(sources.project)?);
    Ok(Document {
        design: Design {
            control: control(sources.project)?,
            parts: Parts::new(List::new(parts).context("the document holds its parts")?)?,
        },
    })
}

/// The names of `config`'s accounts, in their order: `account-<n>` is the
/// `n`th (Q-489).
fn accounts(config: &Config) -> Vec<&str> {
    config
        .users
        .iter()
        .map(|user| user.name.value.as_str())
        .collect()
}

/// The project's administrators' names, in their order: `Admin #n` is the
/// `n`th (Q-489).
fn administrators(project: &Project) -> Vec<&str> {
    project
        .administrators
        .iter()
        .map(|administrator| administrator.name.value.as_str())
        .collect()
}

/// `value` as a text of the model, `what` naming it where it is empty.
fn text(value: &str, what: &str) -> Result<Text, Error> {
    Text::new(value).with_context(|| format!("{what} is empty"))
}

/// A count as an integer of the model.
fn count(value: u64) -> Result<Count, Error> {
    i64::try_from(value)
        .ok()
        .and_then(|value| Integer::new(value).ok())
        .and_then(|value| Count::new(value).ok())
        .with_context(|| format!("{value} is beyond the integers the model holds"))
}

/// The fact of the project's metadata at `field`, which its choices
/// settle: refused, naming its field, where the project's file was read
/// without them -- no project a command reaches here.
fn fact(value: Option<&str>, field: &str) -> Result<Text, Error> {
    let Some(value) = value else {
        return Err(Error::message(format!(
            "the project writes no `{field}`, which its document needs (Q-504)"
        )));
    };
    text(value, &format!("the project's `{field}`"))
}

/// `language` as the model's language: the one predicate of a tag, which
/// `atomos validate` holds the project's `language` to (Q-504).
fn language_of(language: &Text) -> Result<Language, Error> {
    let tag = language.as_text();
    Language::new(tag).with_context(|| format!("the project's `language` {tag:?}"))
}

/// The document control: the project's metadata (DOC, Q-504) and its name.
fn control(project: &Project) -> Result<Control, Error> {
    let organisation = project
        .organisation
        .as_ref()
        .map(|value| value.value.as_str());
    let title = project.title.as_ref().map(|value| value.value.as_str());
    let language = project.language.as_ref().map(|value| value.value.as_str());
    Ok(Control {
        organisation: fact(organisation, "organisation")?,
        title: fact(title, "title")?,
        project: text(&project.name.value, "the project's name")?,
        language: language_of(&fact(language, "language")?)?,
    })
}

/// Chapter 4: the sites and machines the project declares (CFG).
fn system_context(project: &Project) -> Result<Part, Error> {
    let mut sites = Vec::new();
    for site in &project.sites {
        let Some(people) = &site.people else {
            return Err(Error::message(format!(
                "the site {} writes no `people`",
                site.name.value
            )));
        };
        sites.push(Site {
            name: text(&site.name.value, "a site's name")?,
            timezone: text(&site.timezone.value, "a site's timezone")?,
            people: Count::from(people.value),
        });
    }
    // Where a project has one site every machine is at it; with several,
    // each says which.
    let only_site = match project.sites.as_slice() {
        [site] => Some(site.name.value.as_str()),
        _ => None,
    };
    let mut machines = Vec::new();
    for entry in &project.machines {
        machines.push(machine(entry, only_site)?);
    }
    Ok(Part::SystemContext(Applicability::Present(SystemContext {
        sites: List::new(sites).context("the project declares no site")?,
        machines: List::new(machines).context("the project declares no machine")?,
    })))
}

/// The machine of `entry`, at its own site or at `only_site`.
fn machine(entry: &Entry, only_site: Option<&str>) -> Result<Machine, Error> {
    let site = entry.site.as_ref().map(|site| site.value.as_str());
    let Some(site) = site.or(only_site) else {
        return Err(Error::message(format!(
            "the machine {} is at no site",
            entry.name.value
        )));
    };
    Ok(Machine {
        name: text(entry.name.value.as_reference(), "a machine's name")?,
        site: text(site, "a machine's site")?,
        instances: instances(entry.instances.value),
    })
}

/// The model's word for how many machines an entry stands for.
fn instances(instances: Instances) -> atomos_doc_model::Instances {
    match instances {
        Instances::One => atomos_doc_model::Instances::One,
        Instances::Many => atomos_doc_model::Instances::Many,
        Instances::Pair => atomos_doc_model::Instances::Pair,
    }
}

/// Chapter 10: each machine's protection matrix, per network and flow class
/// (ANA, Q-494, roadmap M5.69): every row and cell of the one matrix the
/// binding read off the machine's claims, typed -- what `atomos protection
/// show` says of it -- and a machine no flow passes says so.
fn protection_matrix(machines: &[(Assembled, Matrix)]) -> Result<Part, Error> {
    let mut collected = Vec::new();
    for (machine, protection) in machines {
        let accounts = accounts(&machine.config);
        let mut flows = Vec::new();
        for row in &protection.rows {
            flows.push(flow(row, &accounts)?);
        }
        collected.push(MachineProtection {
            machine: text(&machine.name, "a machine's name")?,
            flows: Listing::of(flows, text(NO_FLOW, "a reason")?),
        });
    }
    Ok(Part::ProtectionMatrix(Applicability::Present(
        ProtectionMatrix {
            machines: List::new(collected).context("the project has no machine to protect")?,
        },
    )))
}

/// Why a machine's matrix has no row.
const NO_FLOW: &str = "no flow passes a network of this machine's";

/// One row of a machine's matrix. Its network, what it goes toward (an
/// address range, a port, a machine) and another machine that holds a cell
/// stand as written, as REQ-DOCUMENT-5 has the model hold the names of
/// networks, links, machines and peers (Q-489); a claim's identifier is
/// given as chapter 30 gives it, so that the cell names the claim the test
/// evidence lists.
fn flow(row: &Row, accounts: &[&str]) -> Result<Flow, Error> {
    let mut cells = Vec::new();
    for (layer, cell) in &row.cells {
        cells.push(ProtectionCell {
            layer: protection_layer(*layer)?,
            kind: cell_kind(cell, accounts)?,
        });
    }
    Ok(Flow {
        class: flow_class(row.flow.class),
        network: text(&row.flow.network, "a flow's network")?,
        toward: text(&row.flow.toward, "what a flow goes toward")?,
        cells: List::new(cells)
            .with_context(|| format!("the flow {} asks for no layer", row.flow))?,
    })
}

/// What `cell` is, in the model's words.
fn cell_kind(cell: &Cell, accounts: &[&str]) -> Result<CellKind, Error> {
    Ok(match cell {
        Cell::Present { mechanism, claim } => CellKind::Present(Presence {
            mechanism: text(mechanism, "a mechanism")?,
            claim: text(&pseudonymous(claim, accounts), "a claim's identifier")?,
        }),
        Cell::AbsentByDesign(why) => CellKind::AbsentByDesign(text(why, "a reason")?),
        Cell::HeldBy(whom) => CellKind::OtherMachine(text(whom, "who holds a cell")?),
        Cell::AtRunTime(row) => CellKind::AtRunTime(text(row, "a roadmap row")?),
        Cell::NotBuilt(row) => CellKind::NotBuilt(text(row, "a roadmap row")?),
        Cell::Gap(weakening) => CellKind::Gap(Gap {
            finding: text(weakening.entry.id, "a finding's identifier")?,
            subject: match &weakening.subject {
                Some(subject) => Applicability::Present(text(subject, "a finding's subject")?),
                None => Applicability::NotApplicable(text(OF_THE_MACHINE, "a reason")?),
            },
        }),
    })
}

/// Why a gap's finding names no subject.
const OF_THE_MACHINE: &str = "its finding is raised once, for the machine as a whole";

/// The model's word for a class of flow.
fn flow_class(class: Class) -> FlowClass {
    match class {
        Class::ClientToClient => FlowClass::ClientToClient,
        Class::ClientToServer => FlowClass::ClientToServer,
        Class::ServerToServer => FlowClass::ServerToServer,
        Class::Routed => FlowClass::Routed,
        Class::Unrouted => FlowClass::Unrouted,
        Class::Outbound => FlowClass::Outbound,
        Class::Inbound => FlowClass::Inbound,
        Class::Unsolicited => FlowClass::Unsolicited,
        Class::ProviderOpening => FlowClass::ProviderOpening,
        Class::ProviderClosed => FlowClass::ProviderClosed,
        Class::ControlPlane => FlowClass::ControlPlane,
        Class::Discovery => FlowClass::Discovery,
        Class::Tunnel => FlowClass::Tunnel,
        Class::SiteLink => FlowClass::SiteLink,
    }
}

/// The model's word for a layer of a flow; refused for a layer of the
/// machine as a whole, which no row of the matrix holds.
fn protection_layer(layer: Layer) -> Result<ProtectionLayer, Error> {
    Ok(match layer {
        Layer::Admission => ProtectionLayer::Admission,
        Layer::Isolation => ProtectionLayer::Isolation,
        Layer::Firewall => ProtectionLayer::Firewall,
        Layer::ThreatLists => ProtectionLayer::ThreatLists,
        Layer::Ingress => ProtectionLayer::IngressProgram,
        Layer::Ids => ProtectionLayer::IntrusionDetection,
        Layer::Decoys => ProtectionLayer::Decoys,
        Layer::RateLimit => ProtectionLayer::RateLimits,
        Layer::Host => ProtectionLayer::DestinationHost,
        Layer::Encryption | Layer::DnsValidation | Layer::Nts | Layer::MandatoryAccessControl => {
            return Err(Error::message(format!(
                "{} holds the machine as a whole, no flow of it",
                layer.named()
            )));
        }
    })
}

/// Chapter 25: the project's scale, and each machine's level, the factors
/// it is made of and the findings its configuration raises, with the
/// configuration's answer to each (ANA, decision 0154).
fn risk_analysis(machines: &[(Assembled, Matrix)], administrators: &[&str]) -> Result<Part, Error> {
    let Some((Assembled { config: first, .. }, _)) = machines.first() else {
        return Err(Error::message("the project has no machine to analyse"));
    };
    let scale = Scale {
        people: count(first.scale.people)?,
        machines: count(first.scale.machines)?,
        tier: tier(first.scale.tier()),
    };
    let mut analysed = Vec::new();
    for (machine, _) in machines {
        analysed.push(machine_risk(machine, administrators)?);
    }
    Ok(Part::RiskAnalysis(Applicability::Present(RiskAnalysis {
        scale,
        machines: List::new(analysed).context("the project has no machine to analyse")?,
    })))
}

/// One machine's risk analysis: the findings its configuration raises, and
/// its SSH host certificate where it ends soon, as `atomos validate` says
/// them.
fn machine_risk(machine: &Assembled, administrators: &[&str]) -> Result<MachineRisk, Error> {
    let Assembled {
        name,
        config,
        lagging,
    } = machine;
    let assessment = atomos_config::risk::assess(config);
    let mut factors = Vec::new();
    for factor in &assessment.factors {
        factors.push(Factor {
            about: text(factor.about, "a factor")?,
            weight: Count::from(u32::from(factor.weight)),
            why: text(&factor.why, "a factor's reason")?,
        });
    }
    let raised = atomos_config::warnings::of_the_configuration(config)
        .into_iter()
        .chain(lagging.iter().cloned())
        .collect();
    let mut findings = Vec::new();
    for said in atomos_config::warnings::said(config, raised, None) {
        let entry = said.warning.entry;
        // An acknowledgement that answers it: one that names it and has
        // not lapsed, which is what gives it a reason.
        let answering = atomos_config::warnings::acknowledgement(config, &said.warning)
            .filter(|_| said.because.is_some());
        findings.push(Finding {
            id: text(entry.id, "a finding's identifier")?,
            title: text(entry.title, "a finding's title")?,
            severity: match said.warning.severity {
                Some(severity) => Applicability::Present(self::severity(severity)),
                None => Applicability::NotApplicable(text(NO_IMPACT, "a reason")?),
            },
            answer: match answering {
                Some(given) => Answer::Acknowledged(acknowledged(given, administrators)?),
                None => Answer::Unacknowledged(text(
                    unanswered(entry.kind, said.warning.holds()),
                    "a reason",
                )?),
            },
        });
    }
    let mut services = Vec::new();
    for exposed in atomos_modules::services::exposures(config)
        .with_context(|| format!("{name}: the exposure of its services"))?
    {
        services.push(ServiceExposure {
            service: text(&exposed.service, "a service's name")?,
            ceiling: Count::from(exposed.ceiling.0),
            ungranted: Count::from(exposed.ungranted.0),
        });
    }
    Ok(MachineRisk {
        machine: text(name, "a machine's name")?,
        level: severity(assessment.level),
        factors: List::new(factors).with_context(|| format!("{name}: no factor of its level"))?,
        findings: Listing::of(findings, text(NO_FINDING, "a reason")?),
        services: Listing::of(services, text(NO_SERVICE, "a reason")?),
    })
}

/// Why a machine's services are none.
const NO_SERVICE: &str = "it runs no service of its project's own";

/// Why a finding stands without a severity.
const NO_IMPACT: &str = "its catalogue entry gives it no impact to weigh";

/// `given` as the document says it (the coordinator's ruling of
/// 2026-12-26 on review 1, item 4 (a)): who signed it, each as `Admin #n`,
/// its place among the project's `administrators`; its last day; and that
/// its reason stands in an export's names annex (M14.33). The reason is a
/// person's own words, which may name a person: the model never holds it
/// (Q-489).
fn acknowledged(
    given: &atomos_config::schema::acknowledge::Acknowledgement,
    administrators: &[&str],
) -> Result<atomos_doc_model::Acknowledgement, Error> {
    let mut signers = Vec::new();
    for signer in &given.signers {
        let Some(place) = administrators.iter().position(|name| name == signer) else {
            return Err(Error::message(format!(
                "an acknowledgement of {} is signed by one who is no administrator of the project",
                given.warning.value
            )));
        };
        signers.push(text(&format!("Admin #{}", place + 1), "a signer")?);
    }
    let until = match &given.expires {
        Some(day) => Applicability::Present(text(&day.value, "an acknowledgement's last day")?),
        None => Applicability::NotApplicable(text(NO_LAST_DAY, "a reason")?),
    };
    Ok(atomos_doc_model::Acknowledgement {
        signers: Listing::of(signers, text(UNSIGNED, "a reason")?),
        until,
        reason: text(IN_THE_ANNEX, "a reason")?,
    })
}

/// Why an acknowledgement names no signer: one in a file is signed by
/// nobody until the project's ledger holds it as a signed act.
const UNSIGNED: &str = "written in the configuration's file, which no administrator signs";

/// Why an acknowledgement has no last day.
const NO_LAST_DAY: &str = "given without a last day: it answers while its facts stay as they were";

/// Where an acknowledgement's reason stands.
const IN_THE_ANNEX: &str = "in the names annex of an export (M14.33): a reason is a person's own \
                            words and may name one, which the document never holds";

/// Why a machine's findings are none.
const NO_FINDING: &str = "its configuration raises no finding";

/// Why a finding of `kind` stands unacknowledged: a held one, unless it
/// `holds` nothing, said alone where the build goes on (`Warning::holds`,
/// the coordinator's ruling of 2026-12-28 on `unbuilt-tpm-staging`).
fn unanswered(kind: Kind, holds: bool) -> &'static str {
    match kind {
        Kind::Held if holds => {
            "held until acknowledged: the build stops until the configuration answers it"
        }
        Kind::Held => "said and not held: the build goes on, and no acknowledgement is asked for",
        Kind::Operational => "what an operation met, which is recorded and never acknowledged",
        Kind::Information => "information, which asks for no answer",
        Kind::Refused => "refused, which no acknowledgement answers",
    }
}

/// The model's word for a severity.
fn severity(severity: atomos_catalogue::Severity) -> Severity {
    match severity {
        atomos_catalogue::Severity::Low => Severity::Low,
        atomos_catalogue::Severity::Medium => Severity::Medium,
        atomos_catalogue::Severity::High => Severity::High,
        atomos_catalogue::Severity::Critical => Severity::Critical,
    }
}

/// The model's word for a size class.
fn tier(tier: atomos_config::risk::Tier) -> Tier {
    match tier {
        atomos_config::risk::Tier::Micro => Tier::Micro,
        atomos_config::risk::Tier::Small => Tier::Small,
        atomos_config::risk::Tier::Medium => Tier::Medium,
        atomos_config::risk::Tier::Large => Tier::Large,
    }
}

/// Chapter 28: each image's bill of materials (SBOM), where any is named;
/// none where none is.
fn software_inventory(
    bills: &[Bill],
    machines: &[(Assembled, Matrix)],
) -> Result<Option<Part>, Error> {
    let mut by_machine = BTreeMap::new();
    for bill in bills {
        let Some(subject) = &bill.document.subject else {
            return Err(Error::message(format!(
                "{}: the bill names no image",
                bill.file
            )));
        };
        let subject = subject.name.as_str();
        if !machines.iter().any(|(machine, _)| machine.name == subject) {
            return Err(Error::message(format!(
                "{}: the bill is of {subject}, no machine of the project",
                bill.file
            )));
        }
        if by_machine.insert(subject, bill).is_some() {
            return Err(Error::message(format!(
                "{}: a second bill of {subject}",
                bill.file
            )));
        }
    }
    let mut collected = Vec::new();
    let billed = machines.iter().filter_map(|(machine, _)| {
        by_machine
            .get(machine.name.as_str())
            .map(|bill| (&machine.name, bill))
    });
    for (name, bill) in billed {
        collected.push(inventoried(name, bill)?);
    }
    Ok(List::new(collected)
        .ok()
        .map(|bills| Part::SoftwareInventory(Applicability::Present(SoftwareInventory { bills }))))
}

/// The model's entry of the bill of the machine `name`.
fn inventoried(name: &str, bill: &Bill) -> Result<atomos_doc_model::Bill, Error> {
    let components = u64::try_from(bill.document.components.len()).unwrap_or(u64::MAX);
    Ok(atomos_doc_model::Bill {
        machine: text(name, "a machine's name")?,
        format: text(&bill.document.origin.format.to_string(), "a bill's format")?,
        components: count(components)?,
        sha512: Sha512::new(bill.sha512.as_str()).context("a bill's digest")?,
    })
}

/// Chapter 30: every claim the build carries into each machine's test
/// image, and how it is broken (TST); not applicable where no machine has
/// a claim.
fn test_evidence(machines: &[(Assembled, Matrix)]) -> Result<Part, Error> {
    let mut collected = Vec::new();
    for (machine, _) in machines {
        let accounts = accounts(&machine.config);
        let mut claims = Vec::new();
        for expectation in machine.config.claims() {
            let id = pseudonymous(&expectation.id, &accounts);
            claims.push(Claim {
                id: text(&id, "a claim's identifier")?,
                level: level(expectation.level),
                breaker: breaker(&expectation.breaker)?,
            });
        }
        // A machine without a claim has nothing in the chapter.
        let machine = text(&machine.name, "a machine's name")?;
        collected.extend(
            List::new(claims)
                .ok()
                .map(|claims| MachineClaims { machine, claims }),
        );
    }
    Ok(Part::TestEvidence(match List::new(collected) {
        Ok(machines) => Applicability::Present(TestEvidence { machines }),
        Err(_) => Applicability::NotApplicable(text(NO_CLAIM, "a reason")?),
    }))
}

/// Why the test evidence is not applicable.
const NO_CLAIM: &str = "no machine of the project carries a claim to test";

/// `id` with each account it names given as `account-<n>`, its place
/// among `accounts` from 1 (Q-489): where its kind names an account, at
/// the place its judgement says ([`atomos_config::expectations::subjects`]);
/// every other name as written, an account's name among them where it is
/// not the account -- a network, a service or a path called so.
fn pseudonymous(id: &str, accounts: &[&str]) -> String {
    let mut said = String::new();
    let mut from = 0;
    for at in atomos_config::expectations::subjects::accounts_in(id, accounts) {
        said.push_str(&id[from..at.start]);
        said.push_str(&placed(&id[at.clone()], accounts));
        from = at.end;
    }
    said.push_str(&id[from..]);
    said
}

/// `name` as `account-<n>` where it is the `n`th of `accounts`; as it is
/// otherwise.
fn placed(name: &str, accounts: &[&str]) -> String {
    accounts
        .iter()
        .position(|account| *account == name)
        .map_or_else(|| name.to_owned(), |place| format!("account-{}", place + 1))
}

/// The model's level of a claim's (§7).
fn level(level: Level) -> atomos_doc_model::Level {
    match level {
        Level::One => atomos_doc_model::Level::One,
        Level::Two => atomos_doc_model::Level::Two,
        Level::Three => atomos_doc_model::Level::Three,
        Level::Four => atomos_doc_model::Level::Four,
    }
}

/// How a claim is broken, in the model's words.
fn breaker(breaker: &Breaker) -> Result<atomos_doc_model::Breaker, Error> {
    Ok(match breaker {
        // A device's joining is broken as a claim of its own kind is, by the
        // test daemon taking the peer off the tunnel, or changing its
        // preshared key, and setting it back.
        Breaker::OfItsKind
        | Breaker::WireguardPeerRemoved { .. }
        | Breaker::WireguardPresharedChanged { .. } => atomos_doc_model::Breaker::OfItsKind(text(
            "the test daemon changes what the claim is about and puts it back",
            "a breaker",
        )?),
        // A breaker that takes this server's voter breaks by the module's
        // own means as well: the voter is when the daemon may, not how; and
        // so does one whose break is a refusal it declares (roadmap M4.97):
        // the refusal is what the daemon wants of it, not how.
        Breaker::Commands { .. }
        | Breaker::TakesAVoter(Guarded::Commands { .. })
        | Breaker::Refusing { .. } => atomos_doc_model::Breaker::Commands(text(
            "the module's own commands make it untrue and true again",
            "a breaker",
        )?),
        // The module's own breaker too, by units rather than commands.
        Breaker::Stopped(_) | Breaker::TakesAVoter(Guarded::Stopped(_)) => {
            atomos_doc_model::Breaker::Commands(text(
                "the test daemon stops the module's units and holds them stopped, then starts \
                 them again",
                "a breaker",
            )?)
        }
        Breaker::Unbreakable(_, why) => {
            atomos_doc_model::Breaker::Unbreakable(text(why, "a breaker's reason")?)
        }
    })
}

/// Chapter 32's contacts: whom to reach in an emergency, each by duty
/// (DOC, Q-504); not applicable where the project writes none, which it
/// may.
fn emergency_contacts(project: &Project) -> Result<Part, Error> {
    let mut contacts = Vec::new();
    for contact in &project.emergency_contacts {
        contacts.push(emergency_contact(contact)?);
    }
    Ok(Part::EmergencyContacts(match List::new(contacts) {
        Ok(contacts) => Applicability::Present(EmergencyContacts { contacts }),
        Err(_) => Applicability::NotApplicable(text(NO_CONTACT, "a reason")?),
    }))
}

/// Why the emergency contacts are not applicable.
const NO_CONTACT: &str = "the project names no emergency contact";

/// One contact, by its duty, with each way it is reached.
fn emergency_contact(contact: &EmergencyContact) -> Result<Contact, Error> {
    let mut reach = Vec::new();
    if let Some(phone) = &contact.phone {
        reach.push(Reach::Phone(text(&phone.value, "a phone number")?));
    }
    if let Some(mail) = &contact.mail {
        reach.push(Reach::Mail(text(&mail.value, "a mail address")?));
    }
    let Ok(reach) = List::new(reach) else {
        return Err(Error::message(format!(
            "the contact {} has no way to reach it",
            contact.duty.value
        )));
    };
    Ok(Contact {
        duty: text(&contact.duty.value, "a contact's duty")?,
        reach,
    })
}

#[cfg(test)]
mod tests {
    use atomos_catalogue::Kind;
    use atomos_config::expectations::{Breaker, Guarded};
    use atomos_config::project::{Instances, Project};
    use atomos_config::risk::Tier;
    use atomos_doc_model::Count;
    use atomos_doc_model::{Applicability, Listing, Part, Reach, ServiceExposure, Text};

    use super::{
        NO_SERVICE, acknowledged, breaker, cell_kind, control, count, emergency_contacts, flow,
        flow_class, instances, level, machine_risk, protection_layer, protection_matrix,
        pseudonymous, risk_analysis, severity, system_context, test_evidence, text, tier,
        unanswered,
    };

    /// A project of two sites with a machine at each, and two emergency
    /// contacts: one reached by telephone, one by mail.
    const PROJECT: &str = "\
name: office
organisation: Example office
title: The office's machines
language: en
sites:
  - name: office
    timezone: Europe/Berlin
    people: 12
  - name: lab
    timezone: UTC
    people: 3
emergency_contacts:
  - duty: IT service desk
    phone: +49 30 1234567
  - duty: Network operations
    mail: noc@example.org
machines:
  - name: gw01
    instances: one
    site: office
  - name: kiosk
    instances: many
    site: lab
";

    /// [`PROJECT`], read.
    fn project() -> Project {
        atomos_config::project::read("atomos.project.yaml", PROJECT).expect("the project reads")
    }

    /// What `collected` was refused with.
    fn refusal<T: std::fmt::Debug>(collected: Result<T, atomos_error::Error>) -> String {
        format!("{:#}", collected.expect_err("refused"))
    }

    /// Verifies: REQ-DOCUMENT-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_project_read_without_its_metadata_settled_is_refused_naming_the_fact() {
        let read = control(&project()).expect("the control");
        assert_eq!(read.organisation.as_text(), "Example office");
        let mut unsettled = project();
        unsettled.language = None;
        assert!(refusal(control(&unsettled)).contains("no `language`"));
        let mut blank = project();
        if let Some(title) = &mut blank.title {
            title.value = " ".to_owned();
        }
        assert!(refusal(control(&blank)).contains("`title` is empty"));
        let mut locale = project();
        if let Some(language) = &mut locale.language {
            language.value = "de_DE.UTF-8".to_owned();
        }
        assert!(refusal(control(&locale)).contains("`language` \"de_DE.UTF-8\""));
    }

    /// An acknowledgement of a finding, read as the configuration writes
    /// one, `expires` its last day where given.
    fn acknowledgement(
        expires: Option<&str>,
    ) -> atomos_config::schema::acknowledge::Acknowledgement {
        let written = |value: &str| {
            atomos_yaml::Spanned::new(value.to_owned(), atomos_text_location::Location::UNKNOWN)
        };
        atomos_config::schema::acknowledge::Acknowledgement {
            warning: written("reached-from-the-internet"),
            subject: None,
            digest: None,
            because: written("the gateway is reached by design; anna said so"),
            expires: expires.map(written),
            signers: Vec::new(),
            proposed_by: None,
        }
    }

    /// Verifies: REQ-DOCUMENT-23, REQ-DOCUMENT-5. Technique: partition. Oracle: specification.
    /// An acknowledgement says who signed it, each as `Admin #n`, or that
    /// nobody did; its last day or that it has none; and that its reason
    /// stands in the names annex -- never the reason, which names anna.
    #[test]
    fn an_acknowledgement_says_its_signers_and_last_day_and_never_its_reason() {
        let administrators = ["nick", "carl"];
        let unsigned = acknowledged(&acknowledgement(None), &administrators).expect("said");
        assert!(matches!(
            unsigned.signers,
            atomos_doc_model::Listing::None(_)
        ));
        assert!(matches!(unsigned.until, Applicability::NotApplicable(_)));
        assert!(unsigned.reason.as_text().contains("names annex"));
        let mut signed = acknowledgement(Some("2027-01-31"));
        signed.signers = vec!["carl".to_owned(), "nick".to_owned()];
        let said = acknowledged(&signed, &administrators).expect("said");
        let atomos_doc_model::Listing::Of(signers) = &said.signers else {
            panic!("its signers");
        };
        let signers: Vec<&str> = signers.items().iter().map(Text::as_text).collect();
        assert_eq!(signers, ["Admin #2", "Admin #1"]);
        assert!(
            matches!(&said.until, Applicability::Present(day) if day.as_text() == "2027-01-31")
        );
        let model = format!("{said:?}");
        assert!(
            !model.contains("anna") && !model.contains("carl"),
            "{model}"
        );
        signed.signers = vec!["mallory".to_owned()];
        assert!(refusal(acknowledged(&signed, &administrators)).contains("no administrator"));
    }

    /// Verifies: REQ-DOCUMENT-8. Technique: partition. Oracle: specification.
    #[test]
    fn each_machine_is_at_its_site_and_one_at_none_of_several_is_refused() {
        let Ok(Part::SystemContext(Applicability::Present(context))) = system_context(&project())
        else {
            panic!("the system context");
        };
        let sites: Vec<&str> = context
            .machines
            .items()
            .iter()
            .map(|machine| machine.site.as_text())
            .collect();
        assert_eq!(sites, ["office", "lab"]);
        let mut nowhere = project();
        nowhere.machines[1].site = None;
        assert!(refusal(system_context(&nowhere)).contains("kiosk is at no site"));
        let mut uncounted = project();
        uncounted.sites[1].people = None;
        assert!(refusal(system_context(&uncounted)).contains("lab writes no `people`"));
    }

    /// Verifies: REQ-DOCUMENT-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_part_whose_source_holds_nothing_is_not_applicable_with_its_reason() {
        assert!(matches!(
            test_evidence(&[]),
            Ok(Part::TestEvidence(Applicability::NotApplicable(_)))
        ));
        let mut uncontacted = project();
        uncontacted.emergency_contacts.clear();
        assert!(matches!(
            emergency_contacts(&uncontacted),
            Ok(Part::EmergencyContacts(Applicability::NotApplicable(_)))
        ));
        assert!(refusal(risk_analysis(&[], &[])).contains("no machine to analyse"));
    }

    /// A machine of a project with a network the internet reaches into,
    /// `more` after its attachment to it.
    fn machine(more: &str) -> atomos_config::schema::Config {
        atomos_config::recommended::on(
            "networks:\n  - name: uplink\n    internet: exposed\n",
            &format!("networks:\n  - network: uplink\n{more}"),
        )
        .expect("a machine")
    }

    /// A tunnel its project grants `CAP_NET_ADMIN`.
    const TUNNEL: &str = "services:\n  - name: tunnel\n    command: [/usr/bin/tunnel]\n    \
                          capabilities: [CAP_NET_ADMIN]\n";

    /// Verifies: M3.242. Technique: partition. Oracle: specification.
    /// The risk analysis shows each service of a machine's project with the
    /// ceiling its unit says and the one it would say granted nothing (the
    /// owner's F2: what a grant opens, measured and shown) -- a grant of
    /// `CAP_NET_ADMIN`, whose check systemd weighs 1000 and the ambient
    /// capabilities' 500, above it -- and of a machine that runs none, why
    /// there is none. The ceilings are the unit builder's own
    /// (`atomos_modules::services::exposures`).
    #[test]
    fn the_risk_analysis_shows_each_service_s_exposure_and_why_a_machine_has_none() {
        let tunnel = machine(TUNNEL);
        let expected = atomos_modules::services::exposures(&tunnel).expect("scored");
        assert!(expected[0].ceiling > expected[0].ungranted, "{expected:?}");
        let shown = ServiceExposure {
            service: text("tunnel", "a service's name").expect("a name"),
            ceiling: Count::from(expected[0].ceiling.0),
            ungranted: Count::from(expected[0].ungranted.0),
        };
        let listed = |services: Vec<ServiceExposure>| {
            Listing::of(services, text(NO_SERVICE, "a reason").expect("a reason"))
        };
        let risk = |name: &str, config: atomos_config::schema::Config| {
            let machine = super::Assembled {
                name: name.to_owned(),
                config: config.into(),
                lagging: Vec::new(),
            };
            machine_risk(&machine, &[]).expect("analysed")
        };
        assert_eq!(risk("gw01", tunnel).services, listed(vec![shown]));
        assert_eq!(risk("ws01", machine("")).services, listed(Vec::new()));
    }

    /// Verifies: M3.242. Technique: error guessing. Oracle: specification.
    /// A service whose unit cannot be written cannot be scored either: the
    /// risk analysis is refused naming the machine, never shown with a
    /// ceiling the machine's unit does not say -- here a service named as
    /// root's account, whose unit the unit builder refuses.
    #[test]
    fn a_service_whose_unit_cannot_be_written_refuses_the_risk_analysis_naming_its_machine() {
        let mut rooted = machine(TUNNEL);
        rooted.services[0].name.value = "root".to_owned();
        let machine = super::Assembled {
            name: "gw01".to_owned(),
            config: rooted.into(),
            lagging: Vec::new(),
        };
        let said = refusal(machine_risk(&machine, &[]));
        assert!(
            said.contains("gw01: the exposure of its services") && said.contains("root"),
            "{said}"
        );
    }

    /// Verifies: REQ-DOCUMENT-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_contact_is_reached_by_telephone_or_mail_and_one_by_neither_is_refused() {
        let Ok(Part::EmergencyContacts(Applicability::Present(written))) =
            emergency_contacts(&project())
        else {
            panic!("the contacts");
        };
        let reached: Vec<&Reach> = written
            .contacts
            .items()
            .iter()
            .flat_map(|contact| contact.reach.items())
            .collect();
        assert!(matches!(reached[..], [Reach::Phone(_), Reach::Mail(_)]));
        let mut unreachable = project();
        unreachable.emergency_contacts[1].mail = None;
        assert!(
            refusal(emergency_contacts(&unreachable))
                .contains("Network operations has no way to reach it")
        );
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: boundary. Oracle: specification.
    #[test]
    fn a_count_beyond_the_model_s_integers_is_refused() {
        assert_eq!(
            count(9_007_199_254_740_991).map(Count::value).ok(),
            Some(9_007_199_254_740_991)
        );
        assert!(refusal(count(9_007_199_254_740_992)).contains("beyond the integers"));
        assert!(count(u64::MAX).is_err());
    }

    /// Verifies: REQ-DOCUMENT-2. Technique: partition. Oracle: specification.
    #[test]
    fn every_word_of_the_sources_has_the_model_s_word() {
        assert_eq!(
            [Instances::One, Instances::Many, Instances::Pair].map(instances),
            [
                atomos_doc_model::Instances::One,
                atomos_doc_model::Instances::Many,
                atomos_doc_model::Instances::Pair
            ]
        );
        assert_eq!(
            [Tier::Micro, Tier::Small, Tier::Medium, Tier::Large].map(tier),
            atomos_doc_model::Tier::ALL
        );
        assert_eq!(
            [
                atomos_catalogue::Severity::Low,
                atomos_catalogue::Severity::Medium,
                atomos_catalogue::Severity::High,
                atomos_catalogue::Severity::Critical
            ]
            .map(severity),
            atomos_doc_model::Severity::ALL
        );
        assert_eq!(
            [
                atomos_config::expectations::Level::One,
                atomos_config::expectations::Level::Two,
                atomos_config::expectations::Level::Three,
                atomos_config::expectations::Level::Four
            ]
            .map(level),
            atomos_doc_model::Level::ALL
        );
        let reasons = [
            (Kind::Held, true),
            (Kind::Held, false),
            (Kind::Operational, false),
            (Kind::Information, false),
            (Kind::Refused, false),
        ]
        .map(|(kind, holds)| unanswered(kind, holds));
        let mut distinct = reasons.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), reasons.len(), "{reasons:?}");
    }

    /// Verifies: REQ-DOCUMENT-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_claim_whose_kind_names_an_account_names_it_by_its_place_and_no_other_name_is_rewritten() {
        let accounts = ["anna", "builder"];
        for (id, said) in [
            ("users:exists/anna", "users:exists/account-1"),
            ("storage:owner/home/anna", "storage:owner/home/account-1"),
            (
                "users:group/builder/anna",
                "users:group/account-2/account-1",
            ),
            ("users:group/anna/video", "users:group/account-1/video"),
            (
                "storage:mounted/home/anna",
                "storage:mounted/home/account-1",
            ),
            (
                "files:owner/home/anna/notes.txt",
                "files:owner/home/account-1/notes.txt",
            ),
            // An account's name where the claim's kind names none, or not
            // at the place it names one: as written.
            ("storage:mounted/srv/anna", "storage:mounted/srv/anna"),
            ("files:owner/srv/anna.txt", "files:owner/srv/anna.txt"),
            (
                "services:reads/anna/srv/media",
                "services:reads/anna/srv/media",
            ),
            ("firewall:answers/anna", "firewall:answers/anna"),
            ("firewall:bogons/anna-net", "firewall:bogons/anna-net"),
            ("time:steerer_alone", "time:steerer_alone"),
        ] {
            assert_eq!(pseudonymous(id, &accounts), said, "{id}");
        }
    }

    /// Verifies: REQ-DOCUMENT-25. Technique: partition. Oracle: specification.
    /// What the binding says of a machine's SSH host certificate where it
    /// ends soon (Q-485) is a finding of its risk analysis, as `atomos
    /// validate` says it; a machine of none has no such finding.
    #[test]
    fn a_host_certificate_the_binding_says_ends_soon_is_a_finding_of_chapter_25() {
        use atomos_doc_model::Listing;
        let ids = |lagging: Vec<atomos_config::warnings::Warning>| -> Vec<String> {
            let (name, config) = machines().swap_remove(1);
            let machine = super::Assembled {
                name,
                config: config.into(),
                lagging,
            };
            match machine_risk(&machine, &[]).expect("its risk").findings {
                Listing::Of(findings) => findings
                    .items()
                    .iter()
                    .map(|finding| finding.id.as_text().to_owned())
                    .collect(),
                Listing::None(_) => Vec::new(),
            }
        };
        let ending = atomos_config::warnings::SSH_HOST_CERTIFICATE_ENDING.id;
        let lagging = atomos_config::warnings::Warning::new(
            &atomos_config::warnings::SSH_HOST_CERTIFICATE_ENDING,
            "desk's SSH host certificate ends in 9 days",
        );
        assert!(ids(vec![lagging]).iter().any(|id| id == ending));
        assert!(!ids(Vec::new()).iter().any(|id| id == ending));
    }

    /// A breaker that takes one of a cluster's voters is the module's own
    /// commands, as every breaker by commands is: the voter is when it may
    /// run, not how it breaks.
    #[test]
    fn a_breaker_that_takes_a_voter_is_said_as_the_module_s_commands() {
        let taken = breaker(&Breaker::TakesAVoter(Guarded::Commands {
            breaks: "false".to_owned(),
            mends: "true".to_owned(),
            outcome: atomos_test_world::answer::Outcome::Otherwise,
        }))
        .expect("a breaker");
        let said = text(
            "the module's own commands make it untrue and true again",
            "a breaker",
        )
        .expect("a text");
        assert_eq!(taken, atomos_doc_model::Breaker::Commands(said));
    }

    /// A cell of the matrix of each kind there is, with what it holds.
    fn every_cell() -> Vec<atomos_config::protection::matrix::Cell> {
        use atomos_config::protection::matrix::{Cell, Weakening};
        vec![
            Cell::Present {
                mechanism: "the input chain, answering what is opened and nothing else",
                claim: "firewall:answers/anna".to_owned(),
            },
            Cell::Present {
                mechanism: "the account's own",
                claim: "users:exists/anna".to_owned(),
            },
            Cell::AbsentByDesign("this machine is the destination"),
            Cell::HeldBy("anna".to_owned()),
            Cell::AtRunTime("M5.74"),
            Cell::NotBuilt("M5.58"),
            Cell::Gap(Weakening {
                entry: &atomos_config::warnings::CLIENTS_NOT_ISOLATED,
                subject: Some("anna".to_owned()),
            }),
            Cell::Gap(Weakening {
                entry: &atomos_config::warnings::THREAT_FEED_LEFT_OUT,
                subject: None,
            }),
        ]
    }

    /// Verifies: REQ-DOCUMENT-25, REQ-DOCUMENT-5. Technique: partition. Oracle: specification.
    /// Each kind of cell is the model's of the same kind, holding what the
    /// matrix holds; its claim is named as chapter 30 names it, and a
    /// network that has an account's name is the network, as written.
    #[test]
    fn each_kind_of_cell_is_the_model_s_and_its_claim_is_named_as_chapter_30_names_it() {
        use atomos_doc_model::{Applicability, CellKind, Gap, Presence};
        let said = |words: &str| text(words, "a text").expect("a text");
        let accounts = ["anna"];
        let kinds: Vec<CellKind> = every_cell()
            .iter()
            .map(|cell| cell_kind(cell, &accounts).expect("a cell"))
            .collect();
        assert_eq!(
            kinds,
            [
                CellKind::Present(Presence {
                    mechanism: said("the input chain, answering what is opened and nothing else"),
                    claim: said("firewall:answers/anna"),
                }),
                CellKind::Present(Presence {
                    mechanism: said("the account's own"),
                    claim: said("users:exists/account-1"),
                }),
                CellKind::AbsentByDesign(said("this machine is the destination")),
                CellKind::OtherMachine(said("anna")),
                CellKind::AtRunTime(said("M5.74")),
                CellKind::NotBuilt(said("M5.58")),
                CellKind::Gap(Gap {
                    finding: said("clients-not-isolated"),
                    subject: Applicability::Present(said("anna")),
                }),
                CellKind::Gap(Gap {
                    finding: said("threat-feed-left-out"),
                    subject: Applicability::NotApplicable(said(
                        "its finding is raised once, for the machine as a whole"
                    )),
                }),
            ]
        );
    }

    /// Verifies: REQ-DOCUMENT-25. Technique: partition. Oracle: specification.
    /// A row is its class, its network and what it goes toward, with each
    /// cell in the matrix's order; a row of no cell, or a cell of a layer
    /// that holds the machine as a whole, is no row of a matrix and is
    /// refused.
    #[test]
    fn a_row_is_its_flow_and_its_cells_and_one_no_matrix_holds_is_refused() {
        use atomos_config::protection::Layer;
        use atomos_config::protection::matrix::{Cell, Class, Flow, Row};
        use atomos_doc_model::{FlowClass, ProtectionLayer};
        let row = |cells| Row {
            flow: Flow {
                class: Class::Routed,
                network: "anna".to_owned(),
                toward: "wan from fd00::/8".to_owned(),
            },
            cells,
        };
        let held = row(vec![
            (Layer::Ids, Cell::NotBuilt("M5.58")),
            (
                Layer::Host,
                Cell::HeldBy("the destination machine".to_owned()),
            ),
        ]);
        let said = flow(&held, &["anna", "wan"]).expect("a row");
        assert_eq!(said.class, FlowClass::Routed);
        assert_eq!(said.network.as_text(), "anna");
        assert_eq!(said.toward.as_text(), "wan from fd00::/8");
        let layers: Vec<ProtectionLayer> =
            said.cells.items().iter().map(|cell| cell.layer).collect();
        assert_eq!(
            layers,
            [
                ProtectionLayer::IntrusionDetection,
                ProtectionLayer::DestinationHost
            ]
        );
        assert!(
            refusal(flow(&row(Vec::new()), &[]))
                .contains("C4 anna: wan from fd00::/8 asks for no layer")
        );
        let machine_wide = row(vec![(Layer::Nts, Cell::NotBuilt("M5.58"))]);
        assert!(refusal(flow(&machine_wide, &[])).contains("NTS holds the machine as a whole"));
    }

    /// Verifies: REQ-DOCUMENT-25. Technique: partition. Oracle: specification.
    /// Every class of flow and every layer of a flow has the model's word,
    /// in the same order; each of the four that hold the machine as a whole
    /// is refused.
    #[test]
    fn every_class_and_layer_of_a_flow_has_the_model_s_word() {
        use atomos_config::protection::Layer;
        use atomos_config::protection::matrix::Class;
        assert_eq!(Class::ALL.map(flow_class), atomos_doc_model::FlowClass::ALL);
        let layers: Vec<_> = Layer::FLOW
            .into_iter()
            .map(|layer| protection_layer(layer).expect("a layer of a flow"))
            .collect();
        assert_eq!(layers, atomos_doc_model::ProtectionLayer::ALL);
        for layer in Layer::ALL
            .into_iter()
            .filter(|layer| !Layer::FLOW.contains(layer))
        {
            assert!(refusal(protection_layer(layer)).contains("holds the machine as a whole"));
        }
    }

    /// Each of `machines` bound as `atomos doc show` binds it, in a project
    /// of the directory `at` that keeps no keys.
    fn bound(
        at: &std::path::Path,
        machines: Vec<(String, atomos_config::schema::Config)>,
    ) -> Vec<(super::Assembled, atomos_config::protection::matrix::Matrix)> {
        machines
            .into_iter()
            .map(|(name, config)| {
                let place = crate::reading::machine_at(
                    &at.join(atomos_config::project::FILE),
                    &name,
                    &at.join(format!("{name}.atomos.yaml")),
                );
                let mut read = super::Assembled {
                    name: name.clone(),
                    config: config.into(),
                    lagging: Vec::new(),
                };
                let (protection, ()) = crate::claiming::bound(
                    &name,
                    &mut read,
                    &crate::claiming::Binding::beside(&place, None),
                    |_| Ok(()),
                )
                .expect("it binds");
                (read, protection)
            })
            .collect()
    }

    /// A project of one network, `network`, and its router `gw`, which
    /// provides it untagged on the card in its slot `pci-0000:00:10.0`, with
    /// `users` its accounts.
    fn router(network: &str, users: &str) -> atomos_config::schema::Config {
        let project = format!(
            "name: home\ndomain: home.arpa\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\n    people: 4\nnetworks:\n  - name: {network}\n    range: \
             10.0.1.0/24\n    vlan: 11\nmachines:\n  - name: gw\n    instances: one\n"
        );
        let router = format!(
            "networks:\n  - network: {network}\n    role: provider\n    socket: \
             pci-0000:00:10.0\n    tagged: false\nvault:\n  unlock: \
             passphrase\n{users}"
        );
        atomos_config::recommended::machine(&project, "gw", &router).expect("it reads")
    }

    /// The router of [`router`] on `lan`, and a desk that stands on no
    /// network: what `atomos init` writes for each.
    fn machines() -> Vec<(String, atomos_config::schema::Config)> {
        let desk =
            atomos_config::recommended::alone("desk.atomos.yaml", "desk", "").expect("it reads");
        vec![
            ("gw".to_owned(), router("lan", "")),
            ("desk".to_owned(), desk),
        ]
    }

    /// The directory of a test's own.
    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-doc-collect-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// Verifies: REQ-DOCUMENT-25, REQ-DOCUMENT-2. Technique: partition. Oracle: specification, relation.
    /// Each machine has its matrix in chapter 10: the router its rows, each
    /// cell held by a claim naming one chapter 30 lists of it, both of one
    /// binding; the desk, which no flow passes, says so with the reason
    /// (Q-461). A project of no machine has no matrix to say.
    #[test]
    fn each_machine_has_its_matrix_and_every_claim_a_cell_names_is_in_the_test_evidence() {
        use atomos_doc_model::{Applicability, CellKind, Listing, Part};
        let at = directory();
        let bound = bound(at.path(), machines());
        let Ok(Part::ProtectionMatrix(Applicability::Present(matrix))) = protection_matrix(&bound)
        else {
            panic!("the protection matrix");
        };
        let Ok(Part::TestEvidence(Applicability::Present(evidence))) = test_evidence(&bound) else {
            panic!("the test evidence");
        };
        let [gw, desk] = matrix.machines.items() else {
            panic!("two machines");
        };
        assert_eq!(gw.machine.as_text(), "gw");
        let Listing::Of(flows) = &gw.flows else {
            panic!("the router's flows");
        };
        assert_eq!(flows.items().len(), bound[0].1.rows.len());
        let listed: Vec<&str> = evidence.machines.items()[0]
            .claims
            .items()
            .iter()
            .map(|claim| claim.id.as_text())
            .collect();
        let named: Vec<&str> = flows
            .items()
            .iter()
            .flat_map(|flow| flow.cells.items())
            .filter_map(|cell| match &cell.kind {
                CellKind::Present(presence) => Some(presence.claim.as_text()),
                _ => None,
            })
            .collect();
        assert!(named.contains(&"networks:peers_counted/lan"), "{named:?}");
        for claim in named {
            assert!(listed.contains(&claim), "{claim} is not in chapter 30");
        }
        assert_eq!(desk.machine.as_text(), "desk");
        assert_eq!(
            desk.flows,
            Listing::None(
                text("no flow passes a network of this machine's", "a reason").expect("a text")
            )
        );
        assert!(refusal(protection_matrix(&[])).contains("no machine to protect"));
    }

    /// Verifies: REQ-DOCUMENT-5, REQ-DOCUMENT-25. Technique: error guessing. Oracle: relation.
    /// A router with an account and a network both named anna, the account
    /// with a file in its home: the account is `account-1` wherever a claim
    /// names it as the account, the network is `anna` wherever it is the
    /// network -- in chapter 10's rows and in every claim of chapter 30
    /// about it -- and so the pseudonym is not undone. Held against the same
    /// router whose account is called zoe, which no claim can confuse with
    /// the network: the two documents' claims are the same, one by one.
    #[test]
    fn an_account_and_a_network_both_named_anna_are_each_said_as_what_it_is_and_the_pseudonym_holds()
     {
        use atomos_doc_model::{Applicability, Listing, Part};
        let at = directory();
        let documented = |account: &str| -> Vec<String> {
            let config = router(
                "anna",
                &format!(
                    "users:\n  - name: {account}\n    shell: /bin/bash\n    service: \
                     false\nfiles:\n  - from: ./notes.txt\n    to: /home/{account}/notes.txt\n"
                ),
            );
            let bound = bound(at.path(), vec![("gw".to_owned(), config)]);
            let Ok(Part::TestEvidence(Applicability::Present(evidence))) = test_evidence(&bound)
            else {
                panic!("the test evidence");
            };
            let Ok(Part::ProtectionMatrix(Applicability::Present(matrix))) =
                protection_matrix(&bound)
            else {
                panic!("the protection matrix");
            };
            let Listing::Of(flows) = &matrix.machines.items()[0].flows else {
                panic!("the router's flows");
            };
            assert!(
                flows
                    .items()
                    .iter()
                    .all(|flow| flow.network.as_text() == "anna")
            );
            evidence.machines.items()[0]
                .claims
                .items()
                .iter()
                .map(|claim| claim.id.as_text().to_owned())
                .collect()
        };
        let anna = documented("anna");
        for id in [
            "users:exists/account-1",
            "files:owner/home/account-1/notes.txt",
            "networks:peers_counted/anna",
        ] {
            assert!(anna.iter().any(|said| said == id), "{id}: {anna:?}");
        }
        assert_eq!(anna, documented("zoe"));
    }
}
