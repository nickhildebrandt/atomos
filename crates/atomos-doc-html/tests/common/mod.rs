// SPDX-License-Identifier: Apache-2.0

//! What the page's tests share: models to render -- a tax firm's office
//! of every part, and models of every shape for the property tests --
//! the page parsed as a browser parses it ([`dom`]), and a section of the
//! page cut out as text.

#![allow(
    dead_code,
    reason = "each test target uses part of what the tests share"
)]

pub(crate) mod dom;

use atomos_doc_model::{
    Acknowledgement, Answer, Applicability, Bill, Breaker, CellKind, Claim, Contact, Control,
    Count, Design, Document, EmergencyContacts, Factor, Finding, Flow, FlowClass, Gap, Instances,
    Language, Level, List, Listing, Machine, MachineClaims, MachineProtection, MachineRisk, Part,
    Parts, Presence, ProtectionCell, ProtectionLayer, ProtectionMatrix, Reach, RiskAnalysis, Scale,
    ServiceExposure, Severity, Sha512, Site, SoftwareInventory, SystemContext, TestEvidence, Text,
    Tier,
};
use proptest::prelude::*;

/// A text of the model.
pub(crate) fn text(words: &str) -> Text {
    Text::new(words).expect("a text")
}

/// The parts of a model, in the table of contents' order.
pub(crate) fn parts(items: Vec<Part>) -> Parts {
    Parts::new(list(items)).expect("parts in order")
}

/// A list of the model.
pub(crate) fn list<T>(items: Vec<T>) -> List<T> {
    List::new(items).expect("a list")
}

/// A count of the model.
pub(crate) fn count(value: u32) -> Count {
    Count::from(value)
}

/// A language tag of the model.
pub(crate) fn language(tag: &str) -> Language {
    Language::new(tag).expect("a language tag")
}

/// A SHA-512 digest of the model, in hexadecimal.
fn sha512(hexadecimal: &str) -> Sha512 {
    Sha512::new(hexadecimal).expect("a SHA-512 digest")
}

/// An acknowledgement signed by `signers` -- or by no one -- until `until`
/// -- or with no last day --, its reason standing where `reason` says.
pub(crate) fn acknowledgement(signers: &[&str], until: Option<&str>, reason: Text) -> Answer {
    Answer::Acknowledged(Acknowledgement {
        signers: Listing::of(
            signers.iter().map(|signer| text(signer)).collect(),
            text("The configuration names no signer."),
        ),
        until: until.map_or_else(
            || Applicability::NotApplicable(text("It answers until it is taken back.")),
            |day| Applicability::Present(text(day)),
        ),
        reason,
    })
}

/// A machine of the office.
fn machine(name: &str, site: &str, instances: Instances) -> Machine {
    Machine {
        name: text(name),
        site: text(site),
        instances,
    }
}

/// A finding.
fn finding(id: &str, title: &str, severity: Option<Severity>, answer: Answer) -> Finding {
    Finding {
        id: text(id),
        title: text(title),
        severity: severity.map_or_else(
            || Applicability::NotApplicable(text("The catalogue gives it no severity.")),
            Applicability::Present,
        ),
        answer,
    }
}

/// The office's risk analysis of three machines: one with findings
/// acknowledged and not, one with a finding not weighed, one without.
fn office_risks() -> Vec<MachineRisk> {
    vec![
        MachineRisk {
            machine: text("gateway"),
            level: Severity::High,
            factors: list(vec![
                Factor {
                    about: text("exposure"),
                    weight: count(3),
                    why: text("It answers the internet on two ports."),
                },
                Factor {
                    about: text("people"),
                    weight: count(1),
                    why: text("Thirty people work behind it."),
                },
            ]),
            findings: Listing::Of(list(vec![
                finding(
                    "ssh-password",
                    "SSH accepts passwords",
                    Some(Severity::Critical),
                    Answer::Unacknowledged(text("No acknowledgement names it.")),
                ),
                finding(
                    "update-window",
                    "Updates wait for a window",
                    Some(Severity::Low),
                    acknowledgement(
                        &["Admin #1", "Admin #2"],
                        Some("2027-03-31"),
                        text("the names annex, entry 1"),
                    ),
                ),
            ])),
            services: Listing::Of(list(vec![
                ServiceExposure {
                    service: text("web-guard"),
                    ceiling: count(21),
                    ungranted: count(17),
                },
                ServiceExposure {
                    service: text("mail-relay"),
                    ceiling: count(19),
                    ungranted: count(19),
                },
            ])),
        },
        MachineRisk {
            machine: text("files"),
            level: Severity::Medium,
            factors: list(vec![Factor {
                about: text("data"),
                weight: count(2),
                why: text("It keeps the clients' records & <archives>."),
            }]),
            findings: Listing::Of(list(vec![finding(
                "backup-local",
                "The backup target is in the same room",
                None,
                acknowledgement(&[], None, text("the names annex, entry 2")),
            )])),
            services: Listing::Of(list(vec![ServiceExposure {
                service: text("records"),
                ceiling: count(35),
                ungranted: count(35),
            }])),
        },
        MachineRisk {
            machine: text("desk"),
            level: Severity::Low,
            factors: list(vec![Factor {
                about: text("people"),
                weight: count(1),
                why: text("One person at a time."),
            }]),
            findings: Listing::None(text("Its configuration raises none.")),
            services: Listing::None(text("It runs no service of the project's own.")),
        },
    ]
}

/// The office's claims on `machine`, one of each breaker.
fn office_claims(machine: &str) -> MachineClaims {
    MachineClaims {
        machine: text(machine),
        claims: list(vec![
            Claim {
                id: text("firewall:answers"),
                level: Level::Three,
                breaker: Breaker::OfItsKind(text("A rule that drops the answer.")),
            },
            Claim {
                id: text("time:synchronised"),
                level: Level::Two,
                breaker: Breaker::Commands(text("The clock is set an hour back.")),
            },
            Claim {
                id: text("boot:verified"),
                level: Level::Four,
                breaker: Breaker::Unbreakable(text(
                    "Firmware refuses an unsigned loader before atomos runs.",
                )),
            },
        ]),
    }
}

/// A cell of the matrix: `layer`, and what it is.
fn layer(layer: ProtectionLayer, kind: CellKind) -> ProtectionCell {
    ProtectionCell { layer, kind }
}

/// The office's protection matrix: the gateway's flows, a cell of every
/// kind among them -- a present one held by a claim of the test evidence,
/// a gap said by a finding of the risk analysis, one by a claim and one by
/// a finding the document has no row of -- and the desk, which no flow
/// passes.
pub(crate) fn office_matrix() -> ProtectionMatrix {
    ProtectionMatrix {
        machines: list(vec![
            MachineProtection {
                machine: text("gateway"),
                flows: Listing::Of(list(vec![
                    Flow {
                        class: FlowClass::Unsolicited,
                        network: text("uplink"),
                        toward: text("the office's networks"),
                        cells: list(vec![
                            layer(
                                ProtectionLayer::Firewall,
                                CellKind::Present(Presence {
                                    mechanism: text("the firewall's input chain"),
                                    claim: text("firewall:answers"),
                                }),
                            ),
                            layer(
                                ProtectionLayer::ThreatLists,
                                CellKind::NotBuilt(text("M21.24")),
                            ),
                            layer(
                                ProtectionLayer::IntrusionDetection,
                                CellKind::AtRunTime(text("M21.29")),
                            ),
                            layer(
                                ProtectionLayer::DestinationHost,
                                CellKind::Gap(Gap {
                                    finding: text("ssh-password"),
                                    subject: Applicability::Present(text("sshd")),
                                }),
                            ),
                        ]),
                    },
                    Flow {
                        class: FlowClass::ClientToClient,
                        network: text("office"),
                        toward: text("another client of office"),
                        cells: list(vec![
                            layer(
                                ProtectionLayer::Isolation,
                                CellKind::Present(Presence {
                                    mechanism: text("the bridge's isolated ports"),
                                    claim: text("isolation:clients"),
                                }),
                            ),
                            layer(
                                ProtectionLayer::Admission,
                                CellKind::AbsentByDesign(text(
                                    "Every port of the office is the firm's own.",
                                )),
                            ),
                            layer(
                                ProtectionLayer::Firewall,
                                CellKind::OtherMachine(text("the destination machine")),
                            ),
                            layer(
                                ProtectionLayer::RateLimits,
                                CellKind::Gap(Gap {
                                    finding: text("open-ports"),
                                    subject: Applicability::NotApplicable(text(
                                        "raised for the machine as a whole",
                                    )),
                                }),
                            ),
                        ]),
                    },
                ])),
            },
            MachineProtection {
                machine: text("desk"),
                flows: Listing::None(text("No network of its passes a flow of another.")),
            },
        ]),
    }
}

/// The office of a tax firm with a branch: two sites, five machines, every
/// part the model holds, findings acknowledged and not, claims of every
/// breaker, contacts reached both ways; its first page in the language
/// `tag`.
pub(crate) fn office(tag: &str) -> Document {
    let machines = vec![
        machine("gateway", "Berlin", Instances::One),
        machine("files", "Berlin", Instances::Pair),
        machine("desk", "Berlin", Instances::Many),
        machine("branch-gateway", "Potsdam", Instances::One),
        machine("branch-desk", "Potsdam", Instances::Many),
    ];
    let risks = office_risks();
    Document {
        design: Design {
            control: Control {
                organisation: text("Steuerberatung Beispiel & Partner"),
                title: text("The office network"),
                project: text("office"),
                language: language(tag),
            },
            parts: parts(vec![
                Part::SystemContext(Applicability::Present(SystemContext {
                    sites: list(vec![
                        Site {
                            name: text("Berlin"),
                            timezone: text("Europe/Berlin"),
                            people: count(24),
                        },
                        Site {
                            name: text("Potsdam"),
                            timezone: text("Europe/Berlin"),
                            people: count(6),
                        },
                    ]),
                    machines: list(machines),
                })),
                Part::ProtectionMatrix(Applicability::Present(office_matrix())),
                Part::RiskAnalysis(Applicability::Present(RiskAnalysis {
                    scale: Scale {
                        people: count(30),
                        machines: count(5),
                        tier: Tier::Small,
                    },
                    machines: list(risks),
                })),
                Part::SoftwareInventory(Applicability::Present(SoftwareInventory {
                    bills: list(vec![
                        Bill {
                            machine: text("gateway"),
                            format: text("CycloneDX 1.7"),
                            components: count(412),
                            sha512: sha512(&"a1".repeat(64)),
                        },
                        Bill {
                            machine: text("files"),
                            format: text("CycloneDX 1.7"),
                            components: count(388),
                            sha512: sha512(&"b2".repeat(64)),
                        },
                    ]),
                })),
                Part::TestEvidence(Applicability::Present(TestEvidence {
                    machines: list(vec![office_claims("gateway"), office_claims("files")]),
                })),
                Part::EmergencyContacts(Applicability::Present(EmergencyContacts {
                    contacts: list(vec![
                        Contact {
                            duty: text("IT on call"),
                            reach: list(vec![
                                Reach::Phone(text("+49 30 1234567")),
                                Reach::Mail(text("it-on-call@example.org")),
                            ]),
                        },
                        Contact {
                            duty: text("Data protection officer"),
                            reach: list(vec![Reach::Mail(text("privacy@example.org"))]),
                        },
                    ]),
                })),
            ]),
        },
    }
}

/// The office with each part not applicable, each with its reason.
pub(crate) fn office_with_nothing_applicable() -> Document {
    let why = |words: &str| text(words);
    let mut document = office("en");
    document.design.parts = parts(vec![
        Part::SystemContext(Applicability::NotApplicable(why(
            "No site is declared yet.",
        ))),
        Part::ProtectionMatrix(Applicability::NotApplicable(why(
            "No machine is bound yet.",
        ))),
        Part::RiskAnalysis(Applicability::NotApplicable(why(
            "Nothing is analysed yet.",
        ))),
        Part::SoftwareInventory(Applicability::NotApplicable(why("No image is built."))),
        Part::TestEvidence(Applicability::NotApplicable(why("No test image is built."))),
        Part::EmergencyContacts(Applicability::NotApplicable(why("The firm keeps none."))),
    ]);
    document
}

/// A text of the model of any shape a page must hold: letters of several
/// scripts, digits, markup's characters, spaces, line ends and characters
/// HTML's input stream refuses -- controls, noncharacters --, never
/// empty.
pub(crate) fn any_text() -> impl Strategy<Value = Text> {
    "[A-Za-z0-9\u{e4}\u{f6}\u{fc}\u{df}\u{e9}\u{3b1}\u{416} &<>\"'#./:+\r\n\u{1}\u{7f}\u{85}\u{fdd0}\u{fffe}-]{0,14}[A-Za-z0-9\u{e4}&<>]"
        .prop_map(|words| text(&words))
}

/// Any machine's risk: any level, one or two factors, and up to three
/// findings of any severity or none weighed, answered either way, or none
/// with its reason.
fn any_risk() -> impl Strategy<Value = MachineRisk> {
    let severity = prop_oneof![
        Just(Severity::Low),
        Just(Severity::Medium),
        Just(Severity::High),
        Just(Severity::Critical)
    ];
    let answer = prop_oneof![
        (
            prop::collection::vec(any_text(), 0..3),
            prop::option::of(any_text()),
            any_text(),
            any_text(),
            any_text()
        )
            .prop_map(|(signers, until, reason, unsigned, endless)| {
                Answer::Acknowledged(Acknowledgement {
                    signers: Listing::of(signers, unsigned),
                    until: until.map_or(
                        Applicability::NotApplicable(endless),
                        Applicability::Present,
                    ),
                    reason,
                })
            }),
        any_text().prop_map(Answer::Unacknowledged)
    ];
    let finding = (
        any_text(),
        any_text(),
        prop::option::of(severity.clone()),
        answer,
        any_text(),
    )
        .prop_map(|(id, title, weighed, answer, why)| Finding {
            id,
            title,
            severity: weighed.map_or(Applicability::NotApplicable(why), Applicability::Present),
            answer,
        });
    let service = (any_text(), 0_u32..101, 0_u32..101).prop_map(|(service, ceiling, ungranted)| {
        ServiceExposure {
            service,
            ceiling: count(ceiling),
            ungranted: count(ungranted),
        }
    });
    let factor = (any_text(), 0_u32..9, any_text()).prop_map(|(about, weight, why)| Factor {
        about,
        weight: count(weight),
        why,
    });
    (
        any_text(),
        severity,
        prop::collection::vec(factor, 1..3),
        prop::collection::vec(finding, 0..4),
        any_text(),
        prop::collection::vec(service, 0..3),
        any_text(),
    )
        .prop_map(
            |(machine, level, factors, findings, why, services, idle)| MachineRisk {
                machine,
                level,
                factors: list(factors),
                findings: Listing::of(findings, why),
                services: Listing::of(services, idle),
            },
        )
}

/// Any claim, of any level and any breaker.
fn any_claim() -> impl Strategy<Value = Claim> {
    let breaker = prop_oneof![
        any_text().prop_map(Breaker::OfItsKind),
        any_text().prop_map(Breaker::Commands),
        any_text().prop_map(Breaker::Unbreakable)
    ];
    (
        any_text(),
        prop::sample::select(Level::ALL.to_vec()),
        breaker,
    )
        .prop_map(|(id, level, breaker)| Claim { id, level, breaker })
}

/// Any contact, reached by telephone, mail or both.
fn any_contact() -> impl Strategy<Value = Contact> {
    let reach = prop_oneof![
        any_text().prop_map(Reach::Phone),
        any_text().prop_map(Reach::Mail)
    ];
    (any_text(), prop::collection::vec(reach, 1..3)).prop_map(|(duty, reach)| Contact {
        duty,
        reach: list(reach),
    })
}

/// Any cell of the matrix: any layer, of any kind.
fn any_cell() -> impl Strategy<Value = ProtectionCell> {
    let kind = prop_oneof![
        (any_text(), any_text())
            .prop_map(|(mechanism, claim)| CellKind::Present(Presence { mechanism, claim })),
        any_text().prop_map(CellKind::AbsentByDesign),
        any_text().prop_map(CellKind::OtherMachine),
        any_text().prop_map(CellKind::AtRunTime),
        any_text().prop_map(CellKind::NotBuilt),
        (any_text(), prop::option::of(any_text()), any_text()).prop_map(
            |(finding, subject, whole)| CellKind::Gap(Gap {
                finding,
                subject: subject
                    .map_or(Applicability::NotApplicable(whole), Applicability::Present),
            })
        ),
    ];
    (prop::sample::select(ProtectionLayer::ALL.to_vec()), kind)
        .prop_map(|(layer, kind)| ProtectionCell { layer, kind })
}

/// Any machine's matrix: up to three flows of any class, each of one to
/// four cells, or none with its reason.
fn any_machine_protection() -> impl Strategy<Value = MachineProtection> {
    let flow = (
        prop::sample::select(FlowClass::ALL.to_vec()),
        any_text(),
        any_text(),
        prop::collection::vec(any_cell(), 1..5),
    )
        .prop_map(|(class, network, toward, cells)| Flow {
            class,
            network,
            toward,
            cells: list(cells),
        });
    (any_text(), prop::collection::vec(flow, 0..4), any_text()).prop_map(|(machine, flows, why)| {
        MachineProtection {
            machine,
            flows: Listing::of(flows, why),
        }
    })
}

/// Any part of the model, present or not applicable.
fn any_part() -> impl Strategy<Value = Part> {
    let site = (any_text(), any_text(), 0_u32..500).prop_map(|(name, timezone, people)| Site {
        name,
        timezone,
        people: count(people),
    });
    let machine = (
        any_text(),
        any_text(),
        prop_oneof![
            Just(Instances::One),
            Just(Instances::Many),
            Just(Instances::Pair)
        ],
    )
        .prop_map(|(name, site, instances)| Machine {
            name,
            site,
            instances,
        });
    prop_oneof![
        (
            prop::collection::vec(site, 1..3),
            prop::collection::vec(machine, 1..5)
        )
            .prop_map(
                |(sites, machines)| Part::SystemContext(Applicability::Present(SystemContext {
                    sites: list(sites),
                    machines: list(machines),
                }))
            ),
        (
            0_u32..999,
            0_u32..99,
            prop::collection::vec(any_risk(), 1..4)
        )
            .prop_map(|(people, machines, risks)| Part::RiskAnalysis(
                Applicability::Present(RiskAnalysis {
                    scale: Scale {
                        people: count(people),
                        machines: count(machines),
                        tier: Tier::Medium,
                    },
                    machines: list(risks),
                })
            )),
        prop::collection::vec((any_text(), any_text(), 0_u32..9999), 1..3).prop_map(|bills| {
            Part::SoftwareInventory(Applicability::Present(SoftwareInventory {
                bills: list(
                    bills
                        .into_iter()
                        .map(|(machine, format, components)| Bill {
                            machine,
                            format,
                            components: count(components),
                            sha512: sha512(&"c3".repeat(64)),
                        })
                        .collect(),
                ),
            }))
        }),
        prop::collection::vec((any_text(), prop::collection::vec(any_claim(), 1..4)), 1..3)
            .prop_map(
                |machines| Part::TestEvidence(Applicability::Present(TestEvidence {
                    machines: list(
                        machines
                            .into_iter()
                            .map(|(machine, claims)| MachineClaims {
                                machine,
                                claims: list(claims),
                            })
                            .collect(),
                    ),
                }))
            ),
        prop::collection::vec(any_machine_protection(), 1..3).prop_map(|machines| {
            Part::ProtectionMatrix(Applicability::Present(ProtectionMatrix {
                machines: list(machines),
            }))
        }),
        prop::collection::vec(any_contact(), 1..3).prop_map(|contacts| Part::EmergencyContacts(
            Applicability::Present(EmergencyContacts {
                contacts: list(contacts),
            })
        )),
        any_text().prop_map(|why| Part::SystemContext(Applicability::NotApplicable(why))),
        any_text().prop_map(|why| Part::ProtectionMatrix(Applicability::NotApplicable(why))),
        any_text().prop_map(|why| Part::RiskAnalysis(Applicability::NotApplicable(why))),
        any_text().prop_map(|why| Part::SoftwareInventory(Applicability::NotApplicable(why))),
        any_text().prop_map(|why| Part::TestEvidence(Applicability::NotApplicable(why))),
        any_text().prop_map(|why| Part::EmergencyContacts(Applicability::NotApplicable(why))),
    ]
}

/// A model of any shape: any control, and one to six parts, each kind
/// once.
pub(crate) fn any_document() -> impl Strategy<Value = Document> {
    (
        any_text(),
        any_text(),
        any_text(),
        prop_oneof![Just("en"), Just("de"), Just("de-AT"), Just("fr")],
        prop::collection::vec(any_part(), 1..7),
    )
        .prop_map(|(organisation, title, project, tag, candidates)| {
            // Each kind of part once, in the table of contents' order, as
            // the model holds them: the first of each kind drawn.
            let chosen: Vec<Part> = Part::WORDS
                .iter()
                .filter_map(|word| candidates.iter().find(|part| part.word() == *word).cloned())
                .collect();
            Document {
                design: Design {
                    control: Control {
                        organisation,
                        title,
                        project,
                        language: language(tag),
                    },
                    parts: parts(chosen),
                },
            }
        })
}

/// The section of `page` whose id is `id`, as the page writes it: from its
/// start tag to its end tag (sections are not nested).
pub(crate) fn section<'a>(page: &'a str, id: &str) -> &'a str {
    let start = page
        .find(&format!("<section id=\"{id}\""))
        .unwrap_or_else(|| panic!("no section {id}"));
    let end =
        page[start..].find("</section>").expect("the section's end") + start + "</section>".len();
    &page[start..end]
}
