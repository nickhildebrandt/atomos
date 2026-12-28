// SPDX-License-Identifier: Apache-2.0

//! The chapters of the parts the model holds, each in the frame every
//! chapter has (the release document's design, §3): its number and title
//! from the design's table of contents, its verdict first -- word and
//! drawn shape -- then its overview, then its details, then the sources
//! its data came from; tables with a header row and a caption that says
//! what they prove. A part that does not apply is no chapter but a row of
//! the document control's "not applicable" table. What a chapter says
//! beyond its model's part is roadmap M14.29's.

use atomos_doc_model::{
    Acknowledgement, Answer, Applicability, Breaker, CellKind, Document, EmergencyContacts,
    FlowClass, Instances, Listing, MachineRisk, Part, ProtectionLayer, ProtectionMatrix, Reach,
    RiskAnalysis, SoftwareInventory, SystemContext, TestEvidence, Text, Tier,
};

use crate::html::{Element, Name, Tag};
use crate::page::{
    Anchors, Column, Kind, Row, Source, View, cell, components, count, filtered, findings, linked,
    pair, sources, table, verdict_box, views,
};
use crate::verdict::Verdict;
use crate::words;

/// The system context's anchor.
pub(crate) const SYSTEM_CONTEXT: &str = "system-context";
/// The sites' table.
pub(crate) const SITES: &str = "sites";
/// The machines' table.
pub(crate) const MACHINES: &str = "machines";
/// The protection matrix's anchor.
pub(crate) const PROTECTION_MATRIX: &str = "protection-matrix";
/// The flows' table.
pub(crate) const FLOWS: &str = "flows";
/// The risk analysis's anchor.
pub(crate) const RISK_ANALYSIS: &str = "risk-analysis";
/// The machines' levels' table.
pub(crate) const LEVELS: &str = "levels";
/// The findings' table.
pub(crate) const FINDINGS: &str = "findings";
/// The software inventory's anchor.
pub(crate) const SOFTWARE_INVENTORY: &str = "software-inventory";
/// The bills' table.
pub(crate) const BILLS: &str = "bills";
/// The test evidence's anchor.
pub(crate) const TEST_EVIDENCE: &str = "test-evidence";
/// The claims' table.
pub(crate) const CLAIMS: &str = "claims";
/// The incident readiness's anchor.
pub(crate) const INCIDENT_READINESS: &str = "incident-readiness";
/// The contacts' table.
pub(crate) const CONTACTS: &str = "contacts";

/// Every id the page's frame and its parts take, which no thing's anchor
/// is given.
pub(crate) const IDS: &[&str] = &[
    "document",
    "start",
    "search",
    "results",
    crate::page::control::ID,
    crate::page::control::NOT_APPLICABLE,
    crate::page::appendix::STANDARDS,
    crate::page::appendix::STANDARDS_TABLE,
    crate::page::appendix::APPROVAL,
    crate::page::appendix::NOTICES,
    SYSTEM_CONTEXT,
    SITES,
    MACHINES,
    PROTECTION_MATRIX,
    FLOWS,
    RISK_ANALYSIS,
    LEVELS,
    FINDINGS,
    SOFTWARE_INVENTORY,
    BILLS,
    TEST_EVIDENCE,
    CLAIMS,
    INCIDENT_READINESS,
    CONTACTS,
];

/// The design's divisions of its chapters.
const ARCHITECTURE: &str = "Part II: Architecture";
/// The design's divisions of its chapters.
const RISK_AND_EVIDENCE: &str = "Part V: Risk and evidence";
/// The design's divisions of its chapters.
const PROCEDURES: &str = "Part VI: Procedures";

/// Every view but the management's, which sees summaries alone.
const DETAILED: [View; 3] = [View::Technical, View::Audit, View::Handover];

/// A chapter of the page.
#[derive(Debug, Clone)]
pub(crate) struct Chapter {
    /// The division of the table of contents it is in.
    pub(crate) division: &'static str,
    /// Its number in the design's table of contents.
    pub(crate) number: u8,
    /// Its title.
    pub(crate) title: &'static str,
    /// Its anchor.
    pub(crate) id: &'static str,
    /// The views it is shown in.
    pub(crate) views: &'static [View],
    /// Its verdict, the verdict's word and what the verdict rests on.
    pub(crate) verdict: (Verdict, &'static str, Vec<Element>),
    /// Its overview, shown in every view the chapter is.
    pub(crate) overview: Vec<Element>,
    /// Its details, the drill-down: closed until opened, or until a link
    /// or the browser's search leads into them (HTML's ancestor details
    /// revealing algorithm); shown in the views that see details.
    pub(crate) details: Vec<Element>,
    /// The sources its data came from.
    pub(crate) sources: &'static [Source],
}

impl Chapter {
    /// Its heading, as the contents name it.
    pub(crate) fn heading(&self) -> String {
        format!("{} {}", self.number, self.title)
    }

    /// The chapter as a section of the page.
    pub(crate) fn element(self) -> Element {
        let (verdict, word, why) = self.verdict;
        let detailed: Vec<View> = self
            .views
            .iter()
            .copied()
            .filter(|view| DETAILED.contains(view) || *view == View::Emergency)
            .collect();
        Element::new(Tag::Section)
            .attribute(Name::Id, self.id)
            .attribute(Name::DataViews, views(self.views))
            .child(
                Element::new(Tag::H2)
                    .child(
                        Element::new(Tag::Span)
                            .attribute(Name::Class, "number")
                            .text(self.number.to_string()),
                    )
                    .text(format!(" {}", self.title)),
            )
            .child(verdict_box(verdict, word, why))
            .children(self.overview)
            .child(
                Element::new(Tag::Details)
                    .attribute(Name::Class, "drill")
                    .attribute(Name::DataViews, views(&detailed))
                    .child(Element::new(Tag::Summary).text(format!("Details of {}", self.title)))
                    .children(self.details),
            )
            .child(sources(self.sources))
    }
}

/// The chapter of every part the model holds that applies, in the table of
/// contents' order: every part that applies is a chapter, and one that
/// does not is the document control's row, never left out.
pub(crate) fn all(document: &Document, anchors: &Anchors) -> Vec<Chapter> {
    let mut chapters: Vec<Chapter> = document
        .design
        .parts
        .items()
        .iter()
        .filter_map(|part| match part {
            Part::SystemContext(Applicability::Present(context)) => {
                Some(system_context(context, anchors))
            }
            Part::ProtectionMatrix(Applicability::Present(matrix)) => {
                Some(protection_matrix(matrix, anchors))
            }
            Part::RiskAnalysis(Applicability::Present(analysis)) => {
                Some(risk_analysis(analysis, anchors))
            }
            Part::SoftwareInventory(Applicability::Present(inventory)) => {
                Some(software_inventory(inventory, anchors))
            }
            Part::TestEvidence(Applicability::Present(evidence)) => {
                Some(test_evidence(evidence, anchors))
            }
            Part::EmergencyContacts(Applicability::Present(contacts)) => {
                Some(incident_readiness(contacts, anchors))
            }
            Part::SystemContext(Applicability::NotApplicable(_))
            | Part::ProtectionMatrix(Applicability::NotApplicable(_))
            | Part::RiskAnalysis(Applicability::NotApplicable(_))
            | Part::SoftwareInventory(Applicability::NotApplicable(_))
            | Part::TestEvidence(Applicability::NotApplicable(_))
            | Part::EmergencyContacts(Applicability::NotApplicable(_)) => None,
        })
        .collect();
    chapters.sort_by_key(|chapter| chapter.number);
    chapters
}

/// A paragraph of text.
fn paragraph(text: impl Into<String>) -> Element {
    Element::new(Tag::P).text(text)
}

/// The statement every chapter that judges nothing opens with.
fn stated(what: &str) -> (Verdict, &'static str, Vec<Element>) {
    (
        Verdict::Stated,
        "Stated",
        vec![paragraph(format!(
            "This chapter states {what}; it judges nothing, and its verdict is no grade."
        ))],
    )
}

/// `count` and the noun for one or many.
fn counted(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// Chapter 4: the sites and the machines in scope.
fn system_context(context: &SystemContext, anchors: &Anchors) -> Chapter {
    let sites = context.sites.items();
    let machines = context.machines.items();
    let site_rows = sites
        .iter()
        .map(|site| Row {
            id: anchors.given(Kind::Site, site.name.as_text()),
            cells: vec![
                cell(site.name.as_text()),
                cell(site.timezone.as_text()),
                count(site.people.value()),
            ],
        })
        .collect();
    let machine_rows = machines
        .iter()
        .map(|machine| Row {
            id: anchors.given(Kind::Machine, machine.name.as_text()),
            cells: vec![
                cell(machine.name.as_text()),
                linked(
                    machine.site.as_text(),
                    anchors.of_thing(Kind::Site, machine.site.as_text()),
                ),
                filtered(instances(machine.instances), machine.instances.word()),
            ],
        })
        .collect();
    Chapter {
        division: ARCHITECTURE,
        number: 4,
        title: "System context",
        id: SYSTEM_CONTEXT,
        views: &[
            View::Technical,
            View::Management,
            View::Audit,
            View::Handover,
        ],
        verdict: stated("the sites and the machines the project's configuration declares"),
        overview: vec![paragraph(format!(
            "The project declares {} and {}.",
            counted(sites.len(), "site", "sites"),
            counted(machines.len(), "machine", "machines")
        ))],
        details: vec![
            Element::new(Tag::H3).text("Sites"),
            table(
                SITES,
                "Every site the project declares, with its machines' timezone and the people working from it.",
                &[
                    Column::text("Site"),
                    Column::text("Timezone"),
                    Column::count("People"),
                ],
                site_rows,
            ),
            Element::new(Tag::H3).text("Machines"),
            table(
                MACHINES,
                "Every machine the project declares, the site it is at and how many machines it is.",
                &[
                    Column::text("Machine"),
                    Column::text("Site"),
                    Column::filtered("Instances"),
                ],
                machine_rows,
            ),
        ],
        sources: &[Source::Configuration],
    }
}

/// The matrix's columns: the machine, the flow's class, where it starts and
/// what it goes toward, then each layer, in the matrix's order.
const FLOW_COLUMNS: [Column; 13] = [
    Column::text("Machine"),
    Column::filtered("Flow class"),
    Column::text("Network"),
    Column::text("Toward"),
    Column::text("Admission"),
    Column::text("Isolation"),
    Column::text("Firewall"),
    Column::text("Threat lists"),
    Column::text("Ingress program"),
    Column::text("Intrusion detection"),
    Column::text("Decoys"),
    Column::text("Rate limits"),
    Column::text("Destination host"),
];

/// What the matrix's cells are, counted.
#[derive(Debug, Clone, Copy, Default)]
struct Cells {
    /// Every cell a flow's class asks for.
    all: usize,
    /// Those present by a claim.
    present: usize,
    /// Those not built yet.
    not_built: usize,
    /// The gaps a weakening opens.
    gaps: usize,
}

/// The flows' rows of `matrix`, a row a flow and a cell a layer, with the
/// machines no flow passes and why, and its cells counted.
fn flow_rows(matrix: &ProtectionMatrix, anchors: &Anchors) -> (Vec<Row>, Vec<Element>, Cells) {
    let mut rows = Vec::new();
    let mut passed_by_none = Vec::new();
    let mut cells = Cells::default();
    for machine in matrix.machines.items() {
        let name = machine.machine.as_text();
        let flows = match &machine.flows {
            Listing::Of(flows) => flows.items(),
            Listing::None(why) => {
                passed_by_none
                    .push(Element::new(Tag::Li).text(format!("{name}: {}", why.as_text())));
                continue;
            }
        };
        for flow in flows {
            let mut row = vec![
                linked(name, anchors.of_thing(Kind::Machine, name)),
                filtered(flow_class(flow.class), flow.class.word()),
                cell(flow.network.as_text()),
                cell(flow.toward.as_text()),
            ];
            for layer in ProtectionLayer::ALL {
                let kind = flow
                    .cells
                    .items()
                    .iter()
                    .find(|given| given.layer == layer)
                    .map(|given| &given.kind);
                row.push(match kind {
                    Some(kind) => {
                        cells.all += 1;
                        match kind {
                            CellKind::Present(_) => cells.present += 1,
                            CellKind::NotBuilt(_) => cells.not_built += 1,
                            CellKind::Gap(_) => cells.gaps += 1,
                            CellKind::AbsentByDesign(_)
                            | CellKind::OtherMachine(_)
                            | CellKind::AtRunTime(_) => {}
                        }
                        layer_cell(kind, name, anchors)
                    }
                    None => cell("not asked for"),
                });
            }
            rows.push(Row {
                id: None,
                cells: row,
            });
        }
    }
    (rows, passed_by_none, cells)
}

/// A cell of the matrix: what the layer is for the flow, the claim that
/// holds a present layer and the finding that says a gap each a link to
/// its row where the document has one.
fn layer_cell(kind: &CellKind, machine: &str, anchors: &Anchors) -> Element {
    let to = |words: &str, anchor: Option<&str>| match anchor {
        Some(anchor) => Element::new(Tag::A)
            .attribute(Name::Href, format!("#{anchor}"))
            .text(words),
        None => Element::new(Tag::Code).text(words),
    };
    match kind {
        CellKind::Present(presence) => {
            let claim = presence.claim.as_text();
            Element::new(Tag::Td)
                .text(format!(
                    "Present: {}, held by ",
                    presence.mechanism.as_text()
                ))
                .child(to(
                    claim,
                    anchors.of_thing(Kind::Claim, &pair(machine, claim)),
                ))
        }
        CellKind::AbsentByDesign(why) => cell(&format!("Absent by design: {}", why.as_text())),
        CellKind::OtherMachine(other) => cell(&format!("Another machine's: {}", other.as_text())),
        CellKind::AtRunTime(row) => cell(&format!("Known at run time: {}", row.as_text())),
        CellKind::NotBuilt(row) => cell(&format!("Not built yet: {}", row.as_text())),
        CellKind::Gap(gap) => {
            let finding = gap.finding.as_text();
            let opened = Element::new(Tag::Td).text("Gap: ").child(to(
                finding,
                anchors.of_thing(Kind::Finding, &pair(machine, finding)),
            ));
            match &gap.subject {
                Applicability::Present(subject) => {
                    opened.text(format!(", for {}", subject.as_text()))
                }
                Applicability::NotApplicable(why) => opened.text(format!(" ({})", why.as_text())),
            }
        }
    }
}

/// A class of flow in words, research network-isolation §7.1's number
/// first.
fn flow_class(class: FlowClass) -> &'static str {
    match class {
        FlowClass::ClientToClient => "C1 client to client",
        FlowClass::ClientToServer => "C2 client to server",
        FlowClass::ServerToServer => "C3 server to server",
        FlowClass::Routed => "C4 routed to another network",
        FlowClass::Unrouted => "C5 to another network, unrouted",
        FlowClass::Outbound => "C6 outbound to the internet",
        FlowClass::Inbound => "C7 inbound to a service let reach",
        FlowClass::Unsolicited => "C8 unsolicited from the internet",
        FlowClass::ProviderOpening => "C9 to what the provider opens",
        FlowClass::ProviderClosed => "C10 to the rest of the provider's",
        FlowClass::ControlPlane => "C11 the link's control plane",
        FlowClass::Discovery => "C12 discovery (mDNS, SSDP)",
        FlowClass::Tunnel => "C13 a WireGuard peer",
        FlowClass::SiteLink => "C14 a link between sites",
    }
}

/// Chapter 10: each machine's flows, and for each layer a flow's class
/// asks for what it is -- the matrix `atomos protection show` says.
fn protection_matrix(matrix: &ProtectionMatrix, anchors: &Anchors) -> Chapter {
    let (rows, passed_by_none, cells) = flow_rows(matrix, anchors);
    let flows = rows.len();
    let mut details = vec![table(
        FLOWS,
        "Each machine's flows, by class, where each starts and what it goes toward, and for each layer the class asks for what that layer is: present by the claim that holds it, absent by design, another machine's, known at run time, not built yet, or a gap a weakening opens, by its finding.",
        &FLOW_COLUMNS,
        rows,
    )];
    if !passed_by_none.is_empty() {
        details.push(Element::new(Tag::H3).text("Machines no flow passes"));
        details.push(Element::new(Tag::Ul).children(passed_by_none));
    }
    Chapter {
        division: ARCHITECTURE,
        number: 10,
        title: "Protection matrix",
        id: PROTECTION_MATRIX,
        views: &DETAILED,
        verdict: stated(
            "each machine's flows and what each layer is for them, as atomos protection show says it",
        ),
        overview: vec![paragraph(format!(
            "The matrices of {} hold {} through their networks, and {}: {} present by a claim, {} not built yet, {}.",
            counted(matrix.machines.items().len(), "machine", "machines"),
            counted(flows, "flow", "flows"),
            counted(
                cells.all,
                "cell a flow's class asks for",
                "cells the flows' classes ask for"
            ),
            cells.present,
            cells.not_built,
            counted(cells.gaps, "gap a weakening opens", "gaps weakenings open")
        ))],
        details,
        sources: &[Source::Analysis, Source::Tests],
    }
}

/// How many machines a declared machine is, in words.
fn instances(instances: Instances) -> &'static str {
    match instances {
        Instances::One => "one machine",
        Instances::Many => "a class of devices alike",
        Instances::Pair => "a pair",
    }
}

/// The findings table's rows of `machines`, with how many findings stand
/// without an acknowledgement and how many are acknowledged.
fn finding_rows(machines: &[MachineRisk], anchors: &Anchors) -> (Vec<Row>, usize, usize) {
    let mut open = 0_usize;
    let mut acknowledged = 0_usize;
    let mut finding_rows = Vec::new();
    for machine in machines {
        let name = machine.machine.as_text();
        for finding in findings(&machine.findings) {
            let (state, reason) = match &finding.answer {
                Answer::Acknowledged(acknowledgement) => {
                    acknowledged += 1;
                    (words::ACKNOWLEDGED, acknowledged_as(acknowledgement))
                }
                Answer::Unacknowledged(reason) => {
                    open += 1;
                    (words::NOT_ACKNOWLEDGED, reason.as_text().to_owned())
                }
            };
            let weight = match &finding.severity {
                Applicability::Present(level) => level.word().to_owned(),
                Applicability::NotApplicable(_) => "not weighed".to_owned(),
            };
            finding_rows.push(Row {
                id: anchors.given(Kind::Finding, &pair(name, finding.id.as_text())),
                cells: vec![
                    Element::new(Tag::Td).child(Element::new(Tag::Code).text(finding.id.as_text())),
                    cell(finding.title.as_text()),
                    linked(name, anchors.of_thing(Kind::Machine, name)),
                    filtered(&weight, &weight),
                    filtered(state, state),
                    match &finding.severity {
                        Applicability::NotApplicable(why) => {
                            cell(&format!("{reason} (Not weighed: {})", why.as_text()))
                        }
                        Applicability::Present(_) => cell(&reason),
                    },
                ],
            });
        }
    }
    (finding_rows, open, acknowledged)
}

/// What an acknowledgement says in the findings table: where its reason
/// stands, who signed it, by the identifiers Q-489 admits, and until when
/// it answers -- or why it has no signer or no last day.
fn acknowledged_as(acknowledgement: &Acknowledgement) -> String {
    let signed = match &acknowledgement.signers {
        Listing::Of(signers) => format!(
            "signed by {}",
            signers
                .items()
                .iter()
                .map(Text::as_text)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Listing::None(why) => format!("signed by no one ({})", why.as_text()),
    };
    let until = match &acknowledgement.until {
        Applicability::Present(day) => format!("until {}", day.as_text()),
        Applicability::NotApplicable(why) => format!("with no last day ({})", why.as_text()),
    };
    format!("{}; {signed}; {until}", acknowledgement.reason.as_text())
}

/// The levels table's rows of `machines`: each machine's level, what it
/// is made of, its findings or why it raises none, and the services of
/// its project's own it runs, each by the exposure its unit is held to.
fn level_rows(machines: &[MachineRisk], anchors: &Anchors) -> Vec<Row> {
    machines
        .iter()
        .map(|machine| {
            let name = machine.machine.as_text();
            let factors: Vec<String> = machine
                .factors
                .items()
                .iter()
                .map(|factor| {
                    format!(
                        "{} (+{}): {}",
                        factor.about.as_text(),
                        factor.weight.value(),
                        factor.why.as_text()
                    )
                })
                .collect();
            let held = match &machine.findings {
                Listing::Of(items) => counted(items.items().len(), "finding", "findings"),
                Listing::None(why) => format!("None: {}", why.as_text()),
            };
            let services = match &machine.services {
                Listing::Of(items) => items
                    .items()
                    .iter()
                    .map(|service| {
                        format!(
                            "{}: {} ({} granted nothing)",
                            service.service.as_text(),
                            exposure(service.ceiling.value()),
                            exposure(service.ungranted.value())
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; "),
                Listing::None(why) => format!("None: {}", why.as_text()),
            };
            Row {
                id: None,
                cells: vec![
                    linked(name, anchors.of_thing(Kind::Machine, name)),
                    filtered(machine.level.word(), machine.level.word()),
                    cell(&factors.join("; ")),
                    cell(&held),
                    cell(&services),
                ],
            }
        })
        .collect()
}

/// An exposure in tenths as `systemd-analyze security` prints it, with one
/// decimal: 23 is 2.3.
fn exposure(tenths: i64) -> String {
    format!("{}.{}", tenths / 10, tenths % 10)
}

/// Chapter 25: the scale, each machine's level and its findings with
/// their answers.
fn risk_analysis(analysis: &RiskAnalysis, anchors: &Anchors) -> Chapter {
    let verdict = Verdict::of_risks(analysis);
    let word = match verdict {
        Verdict::Sound => words::SOUND,
        Verdict::Acknowledged => words::SOUND_ACKNOWLEDGED,
        Verdict::Attention | Verdict::Unverifiable | Verdict::Stated => words::ATTENTION_NEEDED,
    };
    let machines = analysis.machines.items();
    let (finding_rows, open, acknowledged) = finding_rows(machines, anchors);
    let level_rows = level_rows(machines, anchors);
    let scale = &analysis.scale;
    let mut why = vec![paragraph(match verdict {
        Verdict::Sound => "The risk analysis raises no finding on any machine.".to_owned(),
        Verdict::Acknowledged => format!(
            "Every finding is acknowledged, each with where its reason stands, who signed it and until when: {}.",
            counted(acknowledged, "finding", "findings")
        ),
        Verdict::Attention | Verdict::Unverifiable | Verdict::Stated => format!(
            "{} without an acknowledgement, {} acknowledged.",
            counted(open, "finding stands", "findings stand"),
            acknowledged
        ),
    })];
    why.push(paragraph(
        "The acceptance of a risk stays the organisation's: the analysis supplies its inputs.",
    ));
    Chapter {
        division: RISK_AND_EVIDENCE,
        number: 25,
        title: "Risk analysis",
        id: RISK_ANALYSIS,
        views: &[
            View::Technical,
            View::Management,
            View::Audit,
            View::Handover,
        ],
        verdict: (verdict, word, why),
        overview: vec![paragraph(format!(
            "The project is weighed at its scale: {} people and {} machines, size class {} (Recommendation 2003/361/EC). {} analysed.",
            scale.people.value(),
            scale.machines.value(),
            tier(scale.tier),
            counted(machines.len(), "machine is", "machines are")
        ))],
        details: vec![
            Element::new(Tag::H3).text("What is at stake on each machine"),
            table(
                LEVELS,
                "Each machine's level, what it is made of, the findings its configuration raises or why it raises none, and the services of its project's own it runs, each by the exposure its unit is held to on systemd's scale of 0 to 10 and the exposure it would have granted nothing.",
                &[
                    Column::text("Machine"),
                    Column::filtered("Level"),
                    Column::text("Made of"),
                    Column::text("Findings"),
                    Column::text("Services"),
                ],
                level_rows,
            ),
            Element::new(Tag::H3).text("Findings"),
            if finding_rows.is_empty() {
                paragraph("No machine's configuration raises a finding.")
                    .attribute(Name::Id, FINDINGS)
            } else {
                table(
                    FINDINGS,
                    "Every finding the risk analysis raises, its severity, and the configuration's answer: where an acknowledgement's reason stands, who signed it and until when, or why a finding is not acknowledged.",
                    &[
                        Column::text("Finding"),
                        Column::text("Title"),
                        Column::text("Machine"),
                        Column::filtered("Severity"),
                        Column::filtered("Status"),
                        Column::text("The configuration's answer"),
                    ],
                    finding_rows,
                )
            },
        ],
        sources: &[Source::Analysis, Source::Configuration],
    }
}

/// A size class in words.
fn tier(tier: Tier) -> &'static str {
    match tier {
        Tier::Micro => "micro (fewer than 10 people)",
        Tier::Small => "small (fewer than 50)",
        Tier::Medium => "medium (fewer than 250)",
        Tier::Large => "large (250 or more)",
    }
}

/// Chapter 28: each image's bill of materials.
fn software_inventory(inventory: &SoftwareInventory, anchors: &Anchors) -> Chapter {
    let bills = inventory.bills.items();
    let components = components(bills);
    let rows = bills
        .iter()
        .map(|bill| {
            let name = bill.machine.as_text();
            Row {
                id: anchors.given(Kind::Bill, name),
                cells: vec![
                    linked(name, anchors.of_thing(Kind::Machine, name)),
                    cell(bill.format.as_text()),
                    count(bill.components.value()),
                    Element::new(Tag::Td)
                        .child(Element::new(Tag::Code).text(bill.sha512.as_text())),
                ],
            }
        })
        .collect();
    Chapter {
        division: RISK_AND_EVIDENCE,
        number: 28,
        title: "Software inventory",
        id: SOFTWARE_INVENTORY,
        views: &DETAILED,
        verdict: stated("each image's bill of materials as the build wrote it"),
        overview: vec![paragraph(format!(
            "{} list {}.",
            counted(bills.len(), "bill of materials", "bills of materials"),
            counted(components, "component", "components")
        ))],
        details: vec![table(
            BILLS,
            "Each machine's image and the bill of materials the build wrote for it: its format, how many components it lists, and the SHA-512 of its file, by which the bill in the archive is known.",
            &[
                Column::text("Machine"),
                Column::text("Format"),
                Column::count("Components"),
                Column::text("SHA-512 of the bill"),
            ],
            rows,
        )],
        sources: &[Source::Bills],
    }
}

/// Chapter 30: every claim the build carries, and how it is broken.
fn test_evidence(evidence: &TestEvidence, anchors: &Anchors) -> Chapter {
    let mut rows = Vec::new();
    let mut total = 0_usize;
    for machine in evidence.machines.items() {
        let name = machine.machine.as_text();
        for claim in machine.claims.items() {
            total += 1;
            let (kind, how) = match &claim.breaker {
                Breaker::OfItsKind(how) => ("of its kind", how),
                Breaker::Commands(how) => ("commands", how),
                Breaker::Unbreakable(why) => ("unbreakable", why),
            };
            let level = claim.level.number().to_string();
            rows.push(Row {
                id: anchors.given(Kind::Claim, &pair(name, claim.id.as_text())),
                cells: vec![
                    linked(name, anchors.of_thing(Kind::Machine, name)),
                    Element::new(Tag::Td).child(Element::new(Tag::Code).text(claim.id.as_text())),
                    filtered(&level, &level),
                    filtered(kind, kind),
                    cell(how.as_text()),
                ],
            });
        }
    }
    Chapter {
        division: RISK_AND_EVIDENCE,
        number: 30,
        title: "Test evidence",
        id: TEST_EVIDENCE,
        views: &DETAILED,
        verdict: stated(
            "every claim the build carries into its test images and how a test breaks it",
        ),
        overview: vec![paragraph(format!(
            "The build carries {} into the test images of {}.",
            counted(total, "claim", "claims"),
            counted(evidence.machines.items().len(), "machine", "machines")
        ))],
        details: vec![table(
            CLAIMS,
            "Every claim, the level of the test hierarchy it is tested at, and the breaker that makes it fail to prove it can.",
            &[
                Column::text("Machine"),
                Column::text("Claim"),
                Column::filtered("Level"),
                Column::filtered("Breaker"),
                Column::text("How"),
            ],
            rows,
        )],
        sources: &[Source::Tests],
    }
}

/// Chapter 32's contacts: whom to reach in an emergency, each by duty.
fn incident_readiness(contacts: &EmergencyContacts, anchors: &Anchors) -> Chapter {
    let rows = contacts
        .contacts
        .items()
        .iter()
        .enumerate()
        .map(|(place, contact)| {
            let reach: Vec<String> = contact
                .reach
                .items()
                .iter()
                .map(|reach| match reach {
                    Reach::Phone(number) => format!("phone {}", number.as_text()),
                    Reach::Mail(address) => format!("mail {}", address.as_text()),
                })
                .collect();
            Row {
                id: anchors.given(Kind::Contact, &(place + 1).to_string()),
                cells: vec![cell(contact.duty.as_text()), cell(&reach.join(", "))],
            }
        })
        .collect();
    Chapter {
        division: PROCEDURES,
        number: 32,
        title: "Incident readiness",
        id: INCIDENT_READINESS,
        views: &[
            View::Technical,
            View::Audit,
            View::Emergency,
            View::Handover,
        ],
        verdict: stated(
            "whom to reach in an emergency, each by the duty they hold, never by a person's name",
        ),
        overview: vec![paragraph(format!(
            "The project names {}. The persons behind each duty stay the organisation's.",
            counted(
                contacts.contacts.items().len(),
                "emergency contact",
                "emergency contacts"
            )
        ))],
        details: vec![table(
            CONTACTS,
            "Every emergency contact by duty, and how it is reached.",
            &[Column::text("Duty"), Column::text("Reached by")],
            rows,
        )],
        sources: &[Source::Metadata],
    }
}

#[cfg(test)]
mod tests {
    use atomos_doc_model::{Acknowledgement, Applicability, List, Listing, Text, Tier};

    use super::{acknowledged_as, tier};

    /// A text of the model.
    fn text(words: &str) -> Text {
        Text::new(words).expect("a text")
    }

    /// Verifies: REQ-DOCUMENT-18. Technique: partition. Oracle: specification.
    /// Partition over an acknowledgement's signers (some, none) and its last
    /// day (one, none): the findings table says where its reason stands,
    /// each signer by the identifier the model holds or why there is none,
    /// and its last day or why it has none.
    #[test]
    fn an_acknowledgement_says_where_its_reason_stands_who_signed_it_and_until_when() {
        let signed = Acknowledgement {
            signers: Listing::Of(
                List::new(vec![text("Admin #1"), text("Admin #2")]).expect("signers"),
            ),
            until: Applicability::Present(text("2027-03-31")),
            reason: text("the names annex, entry 1"),
        };
        assert_eq!(
            acknowledged_as(&signed),
            "the names annex, entry 1; signed by Admin #1, Admin #2; until 2027-03-31"
        );
        let unsigned = Acknowledgement {
            signers: Listing::None(text("the configuration names none")),
            until: Applicability::NotApplicable(text("it answers until taken back")),
            reason: text("the names annex, entry 2"),
        };
        assert_eq!(
            acknowledged_as(&unsigned),
            "the names annex, entry 2; signed by no one (the configuration names none); with no last day (it answers until taken back)"
        );
    }

    /// Verifies: REQ-DOCUMENT-18. Technique: exhaustive. Oracle: specification.
    /// Exhaustive over the size classes (oracle: Recommendation
    /// 2003/361/EC's head counts): each class says its bound.
    #[test]
    fn each_size_class_says_its_bound() {
        assert_eq!(
            [Tier::Micro, Tier::Small, Tier::Medium, Tier::Large].map(tier),
            [
                "micro (fewer than 10 people)",
                "small (fewer than 50)",
                "medium (fewer than 250)",
                "large (250 or more)",
            ]
        );
    }
}
