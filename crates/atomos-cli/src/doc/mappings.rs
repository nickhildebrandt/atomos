// SPDX-License-Identifier: Apache-2.0

//! Chapter 26's collector, the compliance mappings (MAP, decision 0088,
//! roadmap M14.30): the one data set of `atomos-compliance` rendered for the
//! project -- every framework's rows as they stand, each zone's security
//! levels by IEC 62443-3-3 derived from the mechanisms on it beside the
//! target its asset owner set, and the GDPR's Article 32(1) as the view of
//! Annex A's rows it is.
//!
//! A zone is a network of the project. Its mechanisms are what its machines
//! and its provider show, each through the claims the machines on it are
//! asked ([`atomos_compliance::iec62443::mechanisms`]); a machine of another
//! maker on the zone is no machine of the project, and nothing of its
//! capability is counted.

use anyhow::{Context as _, Error};
use atomos_compliance::iec62443::{self, Foundational, SecurityLevel};
use atomos_compliance::{Framework, Reading, Requirement, Row, Standing, privacy};
use atomos_config::project::{Project, TargetSecurityLevel};
use atomos_config::protection::matrix::Matrix;
use atomos_config::schema::Config;
use atomos_config::schema::networks::Role;
use atomos_doc_model::{
    Applicability, Capability, Carried, Carrier, ComplianceMappings, FrameworkMapping, List,
    Listing, MappingRow, Part, PartlyCarried, PrivacyMeasure, Shortfall, Text, Zone,
};

use super::collect::Assembled;

/// `value` as a text of the model, `what` naming it where it is empty.
fn text(value: &str, what: &str) -> Result<Text, Error> {
    Text::new(value).with_context(|| format!("{what} is empty"))
}

/// Chapter 26: the compliance mappings of the project (MAP).
pub(crate) fn compliance_mappings(
    project: &Project,
    machines: &[(Assembled, Matrix)],
) -> Result<Part, Error> {
    let mut frameworks = Vec::new();
    for framework in Framework::ALL {
        frameworks.push(framework_mapping(framework)?);
    }
    // Each machine's claims, as its binding derived them, beside the
    // networks it is on.
    let asked: Vec<(&Config, Vec<String>)> = machines
        .iter()
        .map(|(machine, _)| {
            let ids = machine
                .config
                .claims()
                .iter()
                .map(|expectation| expectation.id.clone())
                .collect();
            let config: &Config = &machine.config;
            (config, ids)
        })
        .collect();
    let mut zones = Vec::new();
    for network in &project.networks {
        let target = network.target_security_level.map(target);
        zones.push(zone(
            &network.name.value,
            network.wifi.is_some(),
            target,
            &asked,
        )?);
    }
    let mut measures = Vec::new();
    for measure in &privacy::MEASURES {
        measures.push(privacy_measure(measure)?);
    }
    Ok(Part::ComplianceMappings(Applicability::Present(
        ComplianceMappings {
            frameworks: List::new(frameworks).context("the data set maps no framework")?,
            zones: Listing::of(zones, text(NO_ZONE, "a reason")?),
            privacy: List::new(measures).context("the GDPR's view holds no measure")?,
        },
    )))
}

/// The target security level `level` a network writes, 1 to 4 as the
/// configuration reads it: the data set's level a zone is held against,
/// and the model's target, mapped here once.
fn target(level: TargetSecurityLevel) -> (SecurityLevel, atomos_doc_model::TargetSecurityLevel) {
    match level {
        TargetSecurityLevel::One => (
            SecurityLevel::One,
            atomos_doc_model::TargetSecurityLevel::One,
        ),
        TargetSecurityLevel::Two => (
            SecurityLevel::Two,
            atomos_doc_model::TargetSecurityLevel::Two,
        ),
        TargetSecurityLevel::Three => (
            SecurityLevel::Three,
            atomos_doc_model::TargetSecurityLevel::Three,
        ),
        TargetSecurityLevel::Four => (
            SecurityLevel::Four,
            atomos_doc_model::TargetSecurityLevel::Four,
        ),
    }
}

/// Why a project has no zone.
const NO_ZONE: &str = "the project declares no network";

/// `framework`'s rows, as the data set holds them.
fn framework_mapping(framework: Framework) -> Result<FrameworkMapping, Error> {
    let mut rows = Vec::new();
    for row in atomos_compliance::rows().filter(|row| row.requirement.framework() == framework) {
        rows.push(mapping_row(row)?);
    }
    Ok(FrameworkMapping {
        framework: text(framework.word(), "a framework's name")?,
        reading: match framework.reading() {
            Reading::Text => atomos_doc_model::Reading::Text,
            Reading::TitleOnly => atomos_doc_model::Reading::TitleOnly,
        },
        rows: List::new(rows).with_context(|| format!("{} has no row", framework.word()))?,
    })
}

/// Why a requirement of Grundschutz++ has no title in the document.
const UNTITLED: &str = "the catalogue's text is under a licence the document holds none of";

/// One row of the data set.
fn mapping_row(row: &Row) -> Result<MappingRow, Error> {
    let id = row.requirement.identifier();
    let title = match row.requirement.title() {
        Some(title) => Applicability::Present(text(title, "a requirement's title")?),
        None => Applicability::NotApplicable(text(UNTITLED, "a reason")?),
    };
    let standing = match &row.standing {
        Standing::Implemented(carrying) => {
            atomos_doc_model::Standing::Implemented(carried(carrying)?)
        }
        Standing::Partial {
            carrying,
            gap,
            closed_by,
        } => {
            let mut rows = Vec::new();
            for row in *closed_by {
                rows.push(text(row.0, "a row of the roadmap")?);
            }
            atomos_doc_model::Standing::Partial(PartlyCarried {
                carried: carried(carrying)?,
                gap: text(gap, "a gap")?,
                closed_by: Listing::of(rows, text(NO_CLOSING_ROW, "a reason")?),
            })
        }
        Standing::Organisational(carrying) => {
            atomos_doc_model::Standing::Organisational(if carrying.how.is_empty() {
                Applicability::NotApplicable(text(SUPPLIES_NOTHING, "a reason")?)
            } else {
                Applicability::Present(carried(carrying)?)
            })
        }
        Standing::NotApplicable { reason } => {
            atomos_doc_model::Standing::NotApplicable(text(reason, "a reason")?)
        }
    };
    let transposed_by = match row.requirement {
        Requirement::Nis2(measure) => vec![text(&measure.transposed(), "a transposition")?],
        _ => Vec::new(),
    };
    Ok(MappingRow {
        id: text(&id, "a requirement's identifier")?,
        title,
        transposed_by: Listing::of(transposed_by, text(NOT_TRANSPOSED, "a reason")?),
        standing,
    })
}

/// Why a requirement names no national law that transposes it.
const NOT_TRANSPOSED: &str = "no national law transposes it";

/// Why a gap names no row of the roadmap.
const NO_CLOSING_ROW: &str = "no row of the roadmap closes it yet";

/// Why an organisational requirement has nothing of atomos's beside it.
const SUPPLIES_NOTHING: &str = "atomos supplies nothing to it";

/// Why a row names nothing that carries it.
const NAMES_NOTHING: &str = "the row names nothing of atomos's that carries it";

/// What a row carries, and by what: its decisions, rules, code, tests and
/// claims, in that order.
fn carried(carrying: &atomos_compliance::Carrying) -> Result<Carried, Error> {
    let decisions = carrying.decisions.iter().map(|decision| {
        Ok(Carrier::Decision(text(
            &decision.to_string(),
            "a decision",
        )?))
    });
    let rules = carrying
        .rules
        .iter()
        .map(|rule| Ok(Carrier::Rule(text(rule.0, "a rule")?)));
    let code = carrying
        .code
        .iter()
        .map(|code| Ok(Carrier::Code(text(code.0, "a crate")?)));
    let tests = carrying
        .tests
        .iter()
        .map(|test| Ok(Carrier::Test(text(test.0, "a test")?)));
    let claims = carrying
        .claims
        .iter()
        .map(|claim| Ok(Carrier::Claim(text(claim.0, "a claim")?)));
    let by: Vec<Carrier> = decisions
        .chain(rules)
        .chain(code)
        .chain(tests)
        .chain(claims)
        .collect::<Result<_, Error>>()?;
    Ok(Carried {
        how: text(carrying.how, "how a row is carried")?,
        by: Listing::of(by, text(NAMES_NOTHING, "a reason")?),
    })
}

/// The zone `network`, a wireless network or not, with the target its
/// asset owner set: its mechanisms from the machines of `asked` on it and
/// the claims each is asked, and its levels.
fn zone(
    network: &str,
    wireless: bool,
    target: Option<(SecurityLevel, atomos_doc_model::TargetSecurityLevel)>,
    asked: &[(&Config, Vec<String>)],
) -> Result<Zone, Error> {
    let mut provided = false;
    let mut on_it = Vec::new();
    for (config, ids) in asked {
        let Some(attached) = config
            .networks
            .iter()
            .find(|attached| attached.name.value == network)
        else {
            continue;
        };
        provided |= attached.role.value == Role::Provider;
        on_it.push(ids.clone());
    }
    let mechanisms = iec62443::mechanisms(&iec62443::Zone {
        network,
        provided,
        wireless,
        machines: &on_it,
    });
    let capability = iec62443::capability(&mechanisms);
    let (target, short_of) = match target {
        Some((target, written)) => {
            let mut shortfalls = Vec::new();
            for (foundational, level) in capability.short_of(target) {
                let mut held_by = Vec::new();
                for requirement in iec62443::holding(foundational, &mechanisms, target) {
                    held_by.push(text(&requirement.to_string(), "a system requirement")?);
                }
                shortfalls.push(Shortfall {
                    requirement: foundational_of(foundational),
                    level: security_level(level),
                    held_by: List::new(held_by)
                        .context("a foundational requirement short of its target")?,
                });
            }
            (
                Applicability::Present(written),
                Listing::of(shortfalls, text(REACHED, "a reason")?),
            )
        }
        None => (
            Applicability::NotApplicable(text(NOT_SET, "a reason")?),
            Listing::None(text(NO_TARGET, "a reason")?),
        ),
    };
    let level = |foundational| security_level(capability.of(foundational));
    Ok(Zone {
        network: text(network, "a network's name")?,
        capability: Capability {
            identification_and_authentication_control: level(
                Foundational::IdentificationAndAuthenticationControl,
            ),
            use_control: level(Foundational::UseControl),
            system_integrity: level(Foundational::SystemIntegrity),
            data_confidentiality: level(Foundational::DataConfidentiality),
            restricted_data_flow: level(Foundational::RestrictedDataFlow),
            timely_response_to_events: level(Foundational::TimelyResponseToEvents),
            resource_availability: level(Foundational::ResourceAvailability),
        },
        target,
        short_of,
    })
}

/// `foundational` as the model's.
fn foundational_of(foundational: Foundational) -> atomos_doc_model::Foundational {
    match foundational {
        Foundational::IdentificationAndAuthenticationControl => {
            atomos_doc_model::Foundational::IdentificationAndAuthenticationControl
        }
        Foundational::UseControl => atomos_doc_model::Foundational::UseControl,
        Foundational::SystemIntegrity => atomos_doc_model::Foundational::SystemIntegrity,
        Foundational::DataConfidentiality => atomos_doc_model::Foundational::DataConfidentiality,
        Foundational::RestrictedDataFlow => atomos_doc_model::Foundational::RestrictedDataFlow,
        Foundational::TimelyResponseToEvents => {
            atomos_doc_model::Foundational::TimelyResponseToEvents
        }
        Foundational::ResourceAvailability => atomos_doc_model::Foundational::ResourceAvailability,
    }
}

/// Why a zone has no target.
const NOT_SET: &str = "not set: its asset owner set no target security level";

/// Why a zone without a target falls short of none.
const NO_TARGET: &str = "no target is set to fall short of";

/// Why a zone at its target falls short of none.
const REACHED: &str = "it is capable of its target for every foundational requirement";

/// `level` as the model's.
fn security_level(level: SecurityLevel) -> atomos_doc_model::SecurityLevel {
    match level {
        SecurityLevel::Zero => atomos_doc_model::SecurityLevel::Zero,
        SecurityLevel::One => atomos_doc_model::SecurityLevel::One,
        SecurityLevel::Two => atomos_doc_model::SecurityLevel::Two,
        SecurityLevel::Three => atomos_doc_model::SecurityLevel::Three,
        SecurityLevel::Four => atomos_doc_model::SecurityLevel::Four,
    }
}

/// A point of the GDPR's Article 32(1), by the controls of Annex A whose
/// rows answer it.
fn privacy_measure(measure: &privacy::Measure) -> Result<PrivacyMeasure, Error> {
    let mut controls = Vec::new();
    for row in privacy::rows(measure) {
        controls.push(text(&row.requirement.identifier(), "a control")?);
    }
    Ok(PrivacyMeasure {
        point: text(&format!("32(1)({})", measure.point), "a point")?,
        title: text(measure.title, "a point's title")?,
        controls: List::new(controls).context("a point answered by no control")?,
    })
}

#[cfg(test)]
mod tests {
    use atomos_compliance::iec62443::SecurityLevel;
    use atomos_config::project::TargetSecurityLevel;

    use super::{NO_TARGET, NO_ZONE, NOT_SET, compliance_mappings, security_level, target};

    /// A project of one site and one machine, and no network.
    const PROJECT: &str = "\
name: lone
organisation: Example studio
title: The studio's machine
language: en
sites:
  - name: studio
    timezone: UTC
    people: 2
machines:
  - name: ws01
    instances: one
";

    /// The part collected for `project`, as JSON.
    fn collected(project: &str) -> atomos_json::Value {
        let project = atomos_config::project::read("atomos.project.yaml", project)
            .expect("the project reads");
        let part = compliance_mappings(&project, &[]).expect("the part");
        atomos_json::to_value(&part).expect("the part as JSON")
    }

    /// Verifies: REQ-COMPLIANCE-27, REQ-COMPLIANCE-22. Technique: boundary
    /// (a project with no network; a network no machine of the project is
    /// on, with no target). Oracle: specification -- a list that may be
    /// empty says why (Q-461), and a zone with no machine of the project
    /// on it is capable of no level but what nothing needs, its target
    /// said to be not set.
    ///
    /// Class: P.
    #[test]
    fn a_project_without_a_zone_says_so_and_a_zone_without_machines_reaches_nothing() {
        let none = collected(PROJECT);
        let mappings = &none["compliance_mappings"]["present"];
        assert_eq!(mappings["zones"]["none"], NO_ZONE);
        assert_eq!(
            mappings["frameworks"].as_array().map(Vec::len),
            Some(atomos_compliance::Framework::ALL.len())
        );
        let networked = collected(&format!(
            "{PROJECT}networks:\n  - name: hall\n    range: 192.168.40.0/24\n    internet: \
             outbound\n"
        ));
        let zone = &networked["compliance_mappings"]["present"]["zones"]["of"][0];
        assert_eq!(zone["network"], "hall");
        assert_eq!(zone["target"]["not_applicable"], NOT_SET);
        assert_eq!(zone["short_of"]["none"], NO_TARGET);
        let zero = zone["capability"]
            .as_object()
            .expect("a level for each foundational requirement")
            .values()
            .all(|level| *level == 0);
        assert!(zero, "{zone:?}");
    }

    /// Verifies: REQ-COMPLIANCE-22. Technique: exhaustive (every security
    /// level, every target). Oracle: specification -- IEC 62443-3-3's
    /// levels 0 to 4, each written in the document as its own number, and
    /// a target, 1 to 4 as the configuration reads it, the same level in
    /// the data set and in the document.
    ///
    /// Class: P.
    #[test]
    fn each_level_and_each_target_is_the_document_s_own() {
        for level in SecurityLevel::ALL {
            assert_eq!(security_level(level).number(), level.number());
        }
        for level in TargetSecurityLevel::ALL {
            let (held_against, written) = target(level);
            assert_eq!(held_against.number(), level.number());
            assert_eq!(written.number(), level.number());
        }
    }
}
