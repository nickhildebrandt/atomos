// SPDX-License-Identifier: Apache-2.0

//! The first page, in the organisation's language (decision 0314 §2,
//! Q-504): the overall verdict on the ladder, the key figures each a link
//! into its chapter, the largest risks, the emergency entry, and "Is this
//! document genuine?" -- which says the page cannot vouch for itself and
//! shows the model's SHA-512 and its short code to compare outside it
//! (§6). It names no machine, address or key: it is in every view, the
//! management's among them.

use atomos_doc_model::{Answer, Applicability, Document, Finding, Part, Reach, Severity};

use crate::html::{Element, Name, Tag};
use crate::page::{
    Anchors, Kind, View, chapters, components, findings, hexadecimal, pair, short_code, views,
};
use crate::verdict::Verdict;
use crate::words::{self, Words};

/// How many risks the first page lists.
const LARGEST: usize = 5;

/// The first page.
pub(super) fn page(
    document: &Document,
    words: &Words,
    digest: &[u8; 64],
    anchors: &Anchors,
) -> Element {
    let control = &document.design.control;
    let header = Element::new(Tag::Header)
        .child(
            Element::new(Tag::P)
                .attribute(Name::Class, "organisation")
                .text(control.organisation.as_text()),
        )
        .child(
            Element::new(Tag::H1)
                .attribute(Name::Id, "start-title")
                .text(control.title.as_text()),
        )
        .child(
            Element::new(Tag::P)
                .attribute(Name::Class, "facts")
                .text(format!("{} ", words.say(words::RELEASE_DOCUMENT)))
                .child(Element::new(Tag::Code).text(control.project.as_text()))
                .text(format!(" \u{b7} {}", words.say(words::RENDERED_BY))),
        );
    let mut cards: Vec<Element> = risks(document, words, anchors).into_iter().collect();
    cards.extend(emergency(document, words));
    cards.push(genuine(words, digest));
    Element::new(Tag::Section)
        .attribute(Name::Id, "start")
        .attribute(Name::Lang, words.language().tag())
        .attribute(Name::AriaLabelledby, "start-title")
        .attribute(Name::DataViews, views(&View::ALL))
        .child(header)
        .child(overall(document, words))
        .child(
            Element::new(Tag::H2)
                .attribute(Name::Id, "start-figures")
                .text(words.say(words::KEY_FIGURES)),
        )
        .child(figures(document, words))
        .child(
            Element::new(Tag::Div)
                .attribute(Name::Class, "cards")
                .children(cards),
        )
}

/// The overall verdict's box.
fn overall(document: &Document, words: &Words) -> Element {
    let verdict = Verdict::overall(document);
    let (word, why) = match verdict {
        Verdict::Sound => (words::SOUND, words::WHY_SOUND),
        Verdict::Acknowledged => (words::SOUND_ACKNOWLEDGED, words::WHY_ACKNOWLEDGED),
        Verdict::Attention => (words::ATTENTION_NEEDED, words::WHY_ATTENTION),
        Verdict::Unverifiable | Verdict::Stated => {
            (words::NOT_VERIFIABLE, words::WHY_NOT_VERIFIABLE)
        }
    };
    let mut reasons = Element::new(Tag::P).text(format!(
        "{} {} ",
        words.say(why),
        words.say(words::JUDGED_FROM)
    ));
    if verdict != Verdict::Unverifiable {
        reasons = reasons.child(
            Element::new(Tag::A)
                .attribute(Name::Href, format!("#{}", chapters::RISK_ANALYSIS))
                .text(words.say(words::READ_RISK_ANALYSIS)),
        );
    }
    crate::page::verdict_box(
        verdict,
        &format!("{}: {}", words.say(words::OVERALL_VERDICT), words.say(word)),
        vec![reasons],
    )
}

/// The key figures, each a count and a link into the chapter it counts.
fn figures(document: &Document, words: &Words) -> Element {
    let mut figures: Vec<(usize, &str, &str)> = Vec::new();
    for part in document.design.parts.items() {
        match part {
            Part::SystemContext(Applicability::Present(context)) => {
                figures.push((context.sites.items().len(), words::SITES, chapters::SITES));
                figures.push((
                    context.machines.items().len(),
                    words::MACHINES,
                    chapters::MACHINES,
                ));
            }
            Part::RiskAnalysis(Applicability::Present(analysis)) => {
                let all: Vec<&Finding> = analysis
                    .machines
                    .items()
                    .iter()
                    .flat_map(|machine| findings(&machine.findings))
                    .collect();
                let open = all
                    .iter()
                    .filter(|finding| matches!(finding.answer, Answer::Unacknowledged(_)))
                    .count();
                figures.push((open, words::FINDINGS_OPEN, chapters::FINDINGS));
                figures.push((
                    all.len() - open,
                    words::FINDINGS_ACKNOWLEDGED,
                    chapters::FINDINGS,
                ));
            }
            Part::SoftwareInventory(Applicability::Present(inventory)) => {
                let components = components(inventory.bills.items());
                figures.push((components, words::COMPONENTS, chapters::SOFTWARE_INVENTORY));
            }
            Part::TestEvidence(Applicability::Present(evidence)) => {
                let claims = evidence
                    .machines
                    .items()
                    .iter()
                    .map(|machine| machine.claims.items().len())
                    .sum();
                figures.push((claims, words::CLAIMS, chapters::TEST_EVIDENCE));
            }
            Part::EmergencyContacts(Applicability::Present(contacts)) => {
                figures.push((
                    contacts.contacts.items().len(),
                    words::CONTACTS,
                    chapters::INCIDENT_READINESS,
                ));
            }
            _ => {}
        }
    }
    Element::new(Tag::Ul)
        .attribute(Name::Class, "figures")
        .attribute(Name::AriaLabelledby, "start-figures")
        .children(figures.into_iter().map(|(value, label, target)| {
            Element::new(Tag::Li).child(
                Element::new(Tag::A)
                    .attribute(Name::Href, format!("#{target}"))
                    .child(
                        Element::new(Tag::Span)
                            .attribute(Name::Class, "value")
                            .text(value.to_string()),
                    )
                    .child(Element::new(Tag::Span).text(format!(" {}", words.say(label)))),
            )
        }))
}

/// The largest risks: the findings without an acknowledgement first, each
/// by its severity, then the acknowledged, at most [`LARGEST`]; each its
/// identifier and title, a link to its row. `None` where the document
/// holds no risk analysis.
fn risks(document: &Document, words: &Words, anchors: &Anchors) -> Option<Element> {
    let analysis = document
        .design
        .parts
        .items()
        .iter()
        .find_map(|part| match part {
            Part::RiskAnalysis(Applicability::Present(analysis)) => Some(analysis),
            _ => None,
        })?;
    let mut ranked: Vec<(u8, u8, &str, &Finding)> = analysis
        .machines
        .items()
        .iter()
        .flat_map(|machine| {
            findings(&machine.findings)
                .iter()
                .map(move |finding| (machine.machine.as_text(), finding))
        })
        .map(|(machine, finding)| {
            let acknowledged = u8::from(matches!(finding.answer, Answer::Acknowledged(_)));
            (acknowledged, rank(&finding.severity), machine, finding)
        })
        .collect();
    ranked.sort_by_key(|one| (one.0, one.1));
    let list: Vec<Element> = ranked
        .into_iter()
        .take(LARGEST)
        .filter_map(|(_, _, machine, finding)| {
            // Every finding of the analysis has its row's anchor.
            let key = pair(machine, finding.id.as_text());
            let anchor = anchors.of_thing(Kind::Finding, &key)?;
            let answer = match finding.answer {
                Answer::Acknowledged(_) => words::ACKNOWLEDGED,
                Answer::Unacknowledged(_) => words::NOT_ACKNOWLEDGED,
            };
            let text = format!(
                "{}: {} ({}, {})",
                finding.id.as_text(),
                finding.title.as_text(),
                words.say(severity(&finding.severity)),
                words.say(answer)
            );
            Some(
                Element::new(Tag::Li).child(
                    Element::new(Tag::A)
                        .attribute(Name::Href, format!("#{anchor}"))
                        .text(text),
                ),
            )
        })
        .collect();
    let body = if list.is_empty() {
        Element::new(Tag::P).text(words.say(words::WHY_SOUND))
    } else {
        Element::new(Tag::Ol).children(list)
    };
    Some(
        Element::new(Tag::Div)
            .attribute(Name::Class, "card")
            .child(Element::new(Tag::H3).text(words.say(words::LARGEST_RISKS)))
            .child(body),
    )
}

/// A severity's rank: the most severe first, one not weighed last.
fn rank(severity: &Applicability<Severity>) -> u8 {
    match severity {
        Applicability::Present(Severity::Critical) => 0,
        Applicability::Present(Severity::High) => 1,
        Applicability::Present(Severity::Medium) => 2,
        Applicability::Present(Severity::Low) => 3,
        Applicability::NotApplicable(_) => 4,
    }
}

/// A severity's word.
fn severity(severity: &Applicability<Severity>) -> &'static str {
    match severity {
        Applicability::Present(Severity::Critical) => words::CRITICAL,
        Applicability::Present(Severity::High) => words::HIGH,
        Applicability::Present(Severity::Medium) => words::MEDIUM,
        Applicability::Present(Severity::Low) => words::LOW,
        Applicability::NotApplicable(_) => words::NOT_WEIGHED,
    }
}

/// The emergency entry: each contact by its duty, with how it is reached,
/// or why the project names none. `None` where the document holds no
/// emergency contacts.
fn emergency(document: &Document, words: &Words) -> Option<Element> {
    let part = document
        .design
        .parts
        .items()
        .iter()
        .find_map(|part| match part {
            Part::EmergencyContacts(part) => Some(part),
            _ => None,
        })?;
    let body = match part {
        Applicability::Present(contacts) => {
            Element::new(Tag::Ul).children(contacts.contacts.items().iter().map(|contact| {
                let reach: Vec<String> = contact
                    .reach
                    .items()
                    .iter()
                    .map(|reach| match reach {
                        Reach::Phone(number) => {
                            format!("{} {}", words.say(words::PHONE), number.as_text())
                        }
                        Reach::Mail(address) => {
                            format!("{} {}", words.say(words::MAIL), address.as_text())
                        }
                    })
                    .collect();
                Element::new(Tag::Li)
                    .child(Element::new(Tag::Strong).text(contact.duty.as_text()))
                    .text(format!(": {}", reach.join(", ")))
            }))
        }
        Applicability::NotApplicable(why) => Element::new(Tag::P).text(why.as_text()),
    };
    Some(
        Element::new(Tag::Div)
            .attribute(Name::Class, "card emergency")
            .child(Element::new(Tag::H3).text(words.say(words::IN_AN_EMERGENCY)))
            .child(body),
    )
}

/// "Is this document genuine?": the page's own word that it cannot vouch
/// for itself, and the values to compare outside it.
fn genuine(words: &Words, digest: &[u8; 64]) -> Element {
    Element::new(Tag::Div)
        .attribute(Name::Class, "card digest")
        .child(Element::new(Tag::H3).text(words.say(words::GENUINE)))
        .child(Element::new(Tag::P).text(words.say(words::CANNOT_VOUCH)))
        .child(
            Element::new(Tag::Dl)
                .child(Element::new(Tag::Dt).text(words.say(words::MODEL_DIGEST)))
                .child(
                    Element::new(Tag::Dd).child(Element::new(Tag::Code).text(hexadecimal(digest))),
                )
                .child(Element::new(Tag::Dt).text(words.say(words::SHORT_CODE)))
                .child(
                    Element::new(Tag::Dd).child(Element::new(Tag::Code).text(short_code(digest))),
                ),
        )
}

#[cfg(test)]
mod tests {
    use atomos_doc_model::{Applicability, Severity};

    use super::{rank, severity};
    use crate::words;

    /// Verifies: REQ-DOCUMENT-17. Technique: exhaustive. Oracle: specification.
    /// Exhaustive over the severities (oracle: the model's scale, the most
    /// severe first): each ranks below the next more severe and says its
    /// own word.
    #[test]
    fn each_severity_ranks_in_its_order_and_says_its_word() {
        let weighed = [
            (Severity::Critical, words::CRITICAL),
            (Severity::High, words::HIGH),
            (Severity::Medium, words::MEDIUM),
            (Severity::Low, words::LOW),
        ];
        for (at, (one, word)) in weighed.into_iter().enumerate() {
            let one = Applicability::Present(one);
            assert_eq!(usize::from(rank(&one)), at);
            assert_eq!(severity(&one), word);
        }
    }
}
