// SPDX-License-Identifier: Apache-2.0

//! The release document's collectors (decision 0314, the design's §2 and
//! §9): each a function from its source to its part of the model --
//! the project's metadata (DOC) to the document control, the resolved
//! configuration (CFG) to the system context, the risk analysis and its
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

use anyhow::{Context as _, Error, bail};
use atomos_catalogue::Kind;
use atomos_config::expectations::{self, Breaker, Guarded, Level};
use atomos_config::project::{EmergencyContact, Entry, Instances, Project};
use atomos_config::schema::Config;
use atomos_doc_model::{
    Answer, Applicability, Claim, Contact, Control, Count, Design, Document, EmergencyContacts,
    Factor, Finding, Language, List, Listing, Machine, MachineClaims, MachineRisk, Part, Parts,
    Reach, RiskAnalysis, Scale, ServiceExposure, Severity, Sha512, Site, SoftwareInventory,
    SystemContext, TestEvidence, Text, Tier,
};
use atomos_json::canonical::Integer;

/// The sources the document is collected from.
pub(crate) struct Sources<'a> {
    /// The project's file, read.
    pub(crate) project: &'a Project,
    /// Every machine of it, by its name, assembled.
    pub(crate) machines: &'a [(String, Config)],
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

/// The document of `sources`: the document control and every part whose
/// source is there, in the table of contents' order.
pub(crate) fn document(sources: &Sources) -> Result<Document, Error> {
    let mut parts = vec![
        system_context(sources.project)?,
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
        bail!("the project writes no `{field}`, which its document needs (Q-504)");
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
            bail!("the site {} writes no `people`", site.name.value);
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
        bail!("the machine {} is at no site", entry.name.value);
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

/// Chapter 25: the project's scale, and each machine's level, the factors
/// it is made of and the findings its configuration raises, with the
/// configuration's answer to each (ANA, decision 0154).
fn risk_analysis(machines: &[(String, Config)], administrators: &[&str]) -> Result<Part, Error> {
    let Some((_, first)) = machines.first() else {
        bail!("the project has no machine to analyse");
    };
    let scale = Scale {
        people: count(first.scale.people)?,
        machines: count(first.scale.machines)?,
        tier: tier(first.scale.tier()),
    };
    let mut analysed = Vec::new();
    for (name, config) in machines {
        analysed.push(machine_risk(name, config, administrators)?);
    }
    Ok(Part::RiskAnalysis(Applicability::Present(RiskAnalysis {
        scale,
        machines: List::new(analysed).context("the project has no machine to analyse")?,
    })))
}

/// One machine's risk analysis.
fn machine_risk(
    name: &str,
    config: &Config,
    administrators: &[&str],
) -> Result<MachineRisk, Error> {
    let assessment = atomos_config::risk::assess(config);
    let mut factors = Vec::new();
    for factor in &assessment.factors {
        factors.push(Factor {
            about: text(factor.about, "a factor")?,
            weight: Count::from(u32::from(factor.weight)),
            why: text(&factor.why, "a factor's reason")?,
        });
    }
    let raised = atomos_config::warnings::of_the_configuration(config);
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
            bail!(
                "an acknowledgement of {} is signed by one who is no administrator of the project",
                given.warning.value
            );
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
    machines: &[(String, Config)],
) -> Result<Option<Part>, Error> {
    let mut by_machine = BTreeMap::new();
    for bill in bills {
        let Some(subject) = &bill.document.subject else {
            bail!("{}: the bill names no image", bill.file);
        };
        let subject = subject.name.as_str();
        if !machines.iter().any(|(name, _)| name == subject) {
            bail!(
                "{}: the bill is of {subject}, no machine of the project",
                bill.file
            );
        }
        if by_machine.insert(subject, bill).is_some() {
            bail!("{}: a second bill of {subject}", bill.file);
        }
    }
    let mut collected = Vec::new();
    let billed = machines
        .iter()
        .filter_map(|(name, _)| by_machine.get(name.as_str()).map(|bill| (name, bill)));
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
fn test_evidence(machines: &[(String, Config)]) -> Result<Part, Error> {
    let mut collected = Vec::new();
    for (name, config) in machines {
        let accounts: Vec<&str> = config
            .users
            .iter()
            .map(|user| user.name.value.as_str())
            .collect();
        let mut claims = Vec::new();
        for expectation in expectations::derive(config) {
            let id = pseudonymous(&expectation.id, &accounts);
            claims.push(Claim {
                id: text(&id, "a claim's identifier")?,
                level: level(expectation.level),
                breaker: breaker(&expectation.breaker)?,
            });
        }
        // A machine without a claim has nothing in the chapter.
        let machine = text(name, "a machine's name")?;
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

/// `id` with each name in it that is one of `accounts` given as
/// `account-<n>`, its place among them from 1 (Q-489). A name is a run of
/// the characters the one grammar of names takes (lowercase letters,
/// digits, hyphens) after the claim's kind, before the first colon, which
/// is atomos's word: so an account is found where a path or a file's name
/// holds it too (`/home/anna`, `/srv/anna.txt`), and a name that only
/// begins with one (`anna-net`) is another name. A network or service
/// named as an account is given as the account: the model errs towards
/// naming nobody.
fn pseudonymous(id: &str, accounts: &[&str]) -> String {
    let (mut said, subject) = match id.split_once(':') {
        Some((kind, subject)) => (format!("{kind}:"), subject),
        None => (String::new(), id),
    };
    let mut name = String::new();
    for character in subject.chars() {
        if character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-' {
            name.push(character);
        } else {
            said.push_str(&placed(&name, accounts));
            name.clear();
            said.push(character);
        }
    }
    said.push_str(&placed(&name, accounts));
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
        // test daemon taking the peer off the tunnel and setting it back.
        Breaker::OfItsKind | Breaker::WireguardPeerRemoved { .. } => {
            atomos_doc_model::Breaker::OfItsKind(text(
                "the test daemon changes what the claim is about and puts it back",
                "a breaker",
            )?)
        }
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
        bail!("the contact {} has no way to reach it", contact.duty.value);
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
        NO_SERVICE, acknowledged, breaker, control, count, emergency_contacts, instances, level,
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
proprietary: false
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
    fn refusal<T: std::fmt::Debug>(collected: Result<T, anyhow::Error>) -> String {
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
        let machines = [
            ("gw01".to_owned(), tunnel),
            ("ws01".to_owned(), machine("")),
        ];
        let analysed = risk_analysis(&machines, &[]).expect("analysed");
        assert!(
            matches!(
                &analysed,
                Part::RiskAnalysis(Applicability::Present(analysis))
                    if matches!(
                        analysis.machines.items(),
                        [granted, none]
                            if granted.services == listed(vec![shown.clone()])
                                && none.services == listed(Vec::new())
                    )
            ),
            "{analysed:?}"
        );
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
        let said = refusal(risk_analysis(&[("gw01".to_owned(), rooted)], &[]));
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
    fn a_claim_that_names_an_account_names_its_place_instead() {
        let accounts = ["anna", "builder"];
        assert_eq!(
            pseudonymous("storage:owner/home/anna", &accounts),
            "storage:owner/home/account-1"
        );
        assert_eq!(
            pseudonymous("files:owner/srv/anna.txt", &accounts),
            "files:owner/srv/account-1.txt"
        );
        assert_eq!(pseudonymous("anna", &accounts), "account-1");
        assert_eq!(
            pseudonymous("users:exists/anna", &accounts),
            "users:exists/account-1"
        );
        assert_eq!(
            pseudonymous("users:group/builder/anna", &accounts),
            "users:group/account-2/account-1"
        );
        assert_eq!(
            pseudonymous("firewall:bogons/anna-net", &accounts),
            "firewall:bogons/anna-net"
        );
        assert_eq!(
            pseudonymous("time:steerer_alone", &accounts),
            "time:steerer_alone"
        );
    }

    /// A breaker that takes one of a cluster's voters is the module's own
    /// commands, as every breaker by commands is: the voter is when it may
    /// run, not how it breaks.
    #[test]
    fn a_breaker_that_takes_a_voter_is_said_as_the_module_s_commands() {
        let taken = breaker(&Breaker::TakesAVoter(Guarded::Commands {
            breaks: "false".to_owned(),
            mends: "true".to_owned(),
        }))
        .expect("a breaker");
        let said = text(
            "the module's own commands make it untrue and true again",
            "a breaker",
        )
        .expect("a text");
        assert_eq!(taken, atomos_doc_model::Breaker::Commands(said));
    }
}
