// SPDX-License-Identifier: Apache-2.0

//! The cold-start card (roadmap M18.28; D-20261229-2152-17): one page that
//! holds no secret and says how a site of atomos comes back when
//! everything was off -- the order it comes back in, where a person is
//! needed and what they do, and what is done before it happens.
//!
//! When everything is off, nothing serves the manual's web pages, so the
//! card is kept on paper beside the machines. It is one text,
//! [`COLD_START`], and every form of it is made from that text alone: the
//! manual's page "When everything was off" shows it where its line
//! `{{#card cold-start}}` stands, drawn in by the manual's builder
//! ([`Card::markdown`]), and the command line prints it on pages of its own
//! after the emergency sheet, from the same parts. So the card, its paper
//! and the page cannot differ: none is written twice. Here, beside the
//! model of what a machine says of itself, as the waits it names are states
//! a machine says.
//!
//! It holds no secret by construction: its text is constants, and no value
//! of a project or a machine enters it. What it says that atomos does not
//! do yet is marked so on the card itself ([`Standing`]), with the roadmap's
//! row where one carries it.
//!
//! ```
//! use atomos_status::card::COLD_START;
//!
//! let page = COLD_START.markdown();
//! assert!(page.starts_with(COLD_START.lead));
//! assert!(page.contains("### The order a site comes back in"));
//! assert!(page.contains("1. **Power.** "));
//! ```

use std::fmt::Write as _;

/// A card: a page that holds no secret, its parts in the order it is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Card {
    /// What the manual's line `{{#card <name>}}` names it by.
    pub name: &'static str,
    /// Its title.
    pub title: &'static str,
    /// The paragraph under its title: what it is and where it is kept.
    pub lead: &'static str,
    /// Its parts.
    pub parts: &'static [Part],
}

/// A part of a card, under its heading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    /// Its heading.
    pub heading: &'static str,
    /// What it says.
    pub body: Body,
}

/// What a part says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    /// Steps in their order, numbered from one.
    Steps(&'static [Entry]),
    /// Points in no order.
    Points(&'static [Entry]),
}

/// A step or a point of a card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// Its name, a few words.
    pub name: &'static str,
    /// What it says, in sentences.
    pub text: &'static str,
    /// Whether atomos does what it says.
    pub standing: Standing,
}

/// Whether atomos does what an entry of a card says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// It does.
    Built,
    /// It is decided and not built yet: the roadmap's row that carries it,
    /// where one does.
    Awaits(Option<&'static str>),
}

impl Standing {
    /// What follows the entry's text: nothing where it is built, and
    /// otherwise the manual's mark of what is not built yet.
    #[must_use]
    pub fn mark(self) -> String {
        match self {
            Self::Built => String::new(),
            Self::Awaits(Some(row)) => format!(" (roadmap {row}, not built yet)"),
            Self::Awaits(None) => " (decided, not built yet)".to_owned(),
        }
    }
}

impl Card {
    /// The card as the manual's page shows it, beneath a second-level
    /// heading of the page's own: the lead, then each part under a heading
    /// of the third level -- its steps a numbered list, its points a list --
    /// each entry's name in bold before what it says ([`Part::listed`]).
    #[must_use]
    pub fn markdown(&self) -> String {
        let mut page = format!("{}\n", self.lead);
        for part in self.parts {
            let _ = write!(page, "\n### {}\n\n", part.heading);
            for listed in part.listed() {
                let _ = writeln!(
                    page,
                    "{} **{}.** {}",
                    listed.label, listed.name, listed.said
                );
            }
        }
        page
    }
}

/// An entry of a card as every form of the card lists it -- the manual's
/// page and the paper alike -- so that none of them says it in words of its
/// own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// What stands before it: its number and a full stop where its part is
    /// steps, a dash where it is points.
    pub label: String,
    /// Its name.
    pub name: &'static str,
    /// Its text, then its mark ([`Standing::mark`]).
    pub said: String,
}

impl Listed {
    /// Its name, a full stop and what it says, without the label: its line
    /// where no emphasis is drawn, as on the paper.
    #[must_use]
    pub fn line(&self) -> String {
        format!("{}. {}", self.name, self.said)
    }
}

impl Part {
    /// Its entries in their order, each as every form of the card lists it.
    pub fn listed(&self) -> impl Iterator<Item = Listed> + use<> {
        let body = self.body;
        body.entries()
            .iter()
            .enumerate()
            .map(move |(position, entry)| Listed {
                label: match body {
                    Body::Steps(_) => format!("{}.", position + 1),
                    Body::Points(_) => "-".to_owned(),
                },
                name: entry.name,
                said: format!("{}{}", entry.text, entry.standing.mark()),
            })
    }
}

impl Body {
    /// Its steps or its points.
    #[must_use]
    pub const fn entries(&self) -> &'static [Entry] {
        match self {
            Self::Steps(entries) | Self::Points(entries) => entries,
        }
    }
}

/// Where the paper that holds the project's recovery key is kept, as every
/// place that shows its words says it and the cold-start card does: in the
/// business (D-20261229-2152-17), apart from the computers it would be
/// stolen with and from the access to the project's copies outside its
/// sites, and out of a fire's reach -- as it holds the project.
pub const KEPT_APART: &str = "Keep the paper in the business, apart from every administrator's \
                              computer -- a bag that carries the computer and the paper together \
                              gives a thief as much of the project as its administrator has -- \
                              and apart from any access to the project's copies outside its \
                              sites; keep the paper and that access where a fire at the site \
                              reaches neither. Whoever holds the paper holds the project.";

/// The cold-start card: how a site comes back when everything was off, in
/// the order of its layers -- the router's base first, then the agreement
/// of the sites, then the plane -- where a person is needed
/// (D-20261229-2358-6: servers and routers open themselves and start
/// everything; D-20261230-0009: no machine has a start PIN;
/// D-20261230-0015-4 and -0015-8: a lock acts at once), and what is done
/// before it happens (D-20261229-2358-8: a firmware password; the
/// emergency sheet's keeping, [`KEPT_APART`]).
pub const COLD_START: Card = Card {
    name: "cold-start",
    title: "When everything was off: the cold-start card",
    lead: "This card holds no secret. Keep one copy beside the machines and one with the \
           emergency sheet: when everything is off, no web page serves the manual.",
    parts: &[
        Part {
            heading: "The order a site comes back in",
            body: Body::Steps(&[
                Entry {
                    name: "Power",
                    text: "Switch the machines on, in any order. No machine asks for a PIN as \
                           it starts: servers and routers open their own vaults and start \
                           everything they can, and what cannot start yet holds up nothing \
                           else.",
                    // Decided (D-20261229-2358-6), and carried by no one row:
                    // M20.4 takes away the passphrase at boot but keeps it as
                    // the recovery path, and starting everything that can
                    // start is another block's.
                    standing: Standing::Awaits(None),
                },
                Entry {
                    name: "The router's base",
                    text: "Each router routes, gives out addresses, answers names and serves \
                           the time from what it holds itself, before anything of a higher \
                           layer is back. The devices on its networks work again as soon as \
                           it does.",
                    standing: Standing::Awaits(None),
                },
                Entry {
                    name: "The agreement",
                    text: "Once most of the project's sites answer each other, new acts are \
                           signed and entered again. Until then everything granted keeps \
                           working and new acts wait for that majority, except a lock: \
                           revoking the key of a device, a person or an administrator acts at \
                           once wherever it arrives, and is entered later.",
                    standing: Standing::Awaits(None),
                },
                Entry {
                    name: "The plane",
                    text: "Last come the servers of the Management Plane. Once most of them \
                           answer each other, its services start on them: sign-in, monitoring \
                           and the fleet's updates.",
                    standing: Standing::Awaits(None),
                },
            ]),
        },
        Part {
            heading: "Where a person is needed",
            body: Body::Points(&[
                Entry {
                    name: "The firmware refuses to start atomos",
                    text: "A firmware that lost its Secure Boot keys after weeks without power \
                           refuses the project's system and its installation medium. Open the \
                           firmware settings and clear its Secure Boot keys, which leaves it in \
                           setup mode, then start atomos Setup from the project's installer \
                           medium: it puts the project's keys back, and no key of yours is \
                           needed for that.",
                    standing: Standing::Awaits(None),
                },
                Entry {
                    name: "A server waits for the others",
                    text: "A server of a cluster waits until most of its cluster's servers \
                           answer, and says how many do. Where the others cannot come back, an \
                           administrator restores the cluster from the server that is left, \
                           from their own computer: the restore takes effect after its waiting \
                           period unless another administrator objects.",
                    // Decided, and carried by no one row: M7.44 restores a
                    // cluster as an approved plan, without the waiting period
                    // and the objection, which are another block's.
                    standing: Standing::Awaits(None),
                },
                Entry {
                    name: "A router cannot issue certificates",
                    text: "A router that was off for more than 13 months has an issuing key \
                           that ended. An administrator renews it with the project's root, \
                           from their own computer.",
                    standing: Standing::Awaits(None),
                },
                Entry {
                    name: "A request waits out its period",
                    text: "A cluster restored, a register founded anew or an administrator \
                           entered by the emergency sheet takes effect only after its waiting \
                           period, which every machine shows with the moment it ends. Any \
                           administrator can object until then.",
                    standing: Standing::Awaits(None),
                },
            ]),
        },
        Part {
            heading: "Before it happens",
            body: Body::Points(&[
                Entry {
                    name: "A firmware password",
                    text: "Set one on every machine, and keep it with the emergency sheet: \
                           whoever can start atomos Setup at a machine can wipe it, and atomos \
                           cannot prevent that.",
                    standing: Standing::Built,
                },
                Entry {
                    name: "The emergency sheet",
                    text: KEPT_APART,
                    standing: Standing::Built,
                },
            ]),
        },
    ],
};

#[cfg(test)]
mod tests {
    use super::{Body, COLD_START, Card, Entry, KEPT_APART, Part, Standing};

    /// A card of two parts, one of each body and each standing, to hold
    /// the page's form to.
    const SMALL: Card = Card {
        name: "small",
        title: "A small card",
        lead: "It holds no secret.",
        parts: &[
            Part {
                heading: "In order",
                body: Body::Steps(&[
                    Entry {
                        name: "First",
                        text: "Do this.",
                        standing: Standing::Built,
                    },
                    Entry {
                        name: "Then",
                        text: "Do that.",
                        standing: Standing::Awaits(Some("M1.1")),
                    },
                ]),
            },
            Part {
                heading: "Whenever",
                body: Body::Points(&[Entry {
                    name: "Always",
                    text: "Keep it.",
                    standing: Standing::Awaits(None),
                }]),
            },
        ],
    };

    /// Verifies: REQ-STATUS-33, REQ-STATUS-34. Technique: partition. Oracle: specification.
    #[test]
    fn the_manual_shows_the_lead_then_each_part_under_a_heading_its_steps_numbered() {
        // Oracle: CommonMark's ordered and bullet lists (spec 0.31.2,
        // sections 5.2 and 5.3), each entry's name in strong emphasis, and
        // the manual's mark of what is not built yet, "(roadmap M<n>, not
        // built yet)", as its pages write it.
        assert_eq!(
            SMALL.markdown(),
            "It holds no secret.\n\
             \n\
             ### In order\n\
             \n\
             1. **First.** Do this.\n\
             2. **Then.** Do that. (roadmap M1.1, not built yet)\n\
             \n\
             ### Whenever\n\
             \n\
             - **Always.** Keep it. (decided, not built yet)\n"
        );
    }

    /// Verifies: REQ-STATUS-33. Technique: partition. Oracle: specification.
    #[test]
    fn each_entry_is_listed_by_its_number_or_a_dash_its_name_and_what_it_says() {
        // Oracle: the card's form as its page and its paper write it, held
        // by hand: steps numbered from one in their order, points by a
        // dash, the name, then the text and the mark of what is not built.
        let listed: Vec<(String, String)> = SMALL
            .parts
            .iter()
            .flat_map(Part::listed)
            .map(|listed| (listed.label.clone(), listed.line()))
            .collect();
        let expected = [
            ("1.", "First. Do this."),
            ("2.", "Then. Do that. (roadmap M1.1, not built yet)"),
            ("-", "Always. Keep it. (decided, not built yet)"),
        ]
        .map(|(label, line)| (label.to_owned(), line.to_owned()));
        assert_eq!(listed, expected);
    }

    /// Verifies: REQ-STATUS-35. Technique: partition. Oracle: specification.
    #[test]
    fn the_cold_start_card_comes_back_in_the_order_of_its_layers() {
        // Oracle: the principle that starting needs only what lies on the
        // machine and below it: the router's base first, then the sites'
        // agreement, then the plane, after the power each of them needs.
        let order: Vec<&str> = COLD_START.parts[0]
            .body
            .entries()
            .iter()
            .map(|entry| entry.name)
            .collect();
        assert_eq!(
            order,
            ["Power", "The router's base", "The agreement", "The plane"]
        );
        assert!(matches!(COLD_START.parts[0].body, Body::Steps(_)));
        assert_eq!(COLD_START.name, "cold-start");
        let headings: Vec<&str> = COLD_START.parts.iter().map(|part| part.heading).collect();
        assert_eq!(
            headings,
            [
                "The order a site comes back in",
                "Where a person is needed",
                "Before it happens"
            ]
        );
    }

    /// Verifies: REQ-STATUS-35. Technique: partition. Oracle: specification.
    #[test]
    fn the_cold_start_card_says_the_decided_waits_and_no_start_pin() {
        // Oracle: D-20261230-0009 (no start PIN), D-20261229-2358-6 (servers
        // and routers open themselves and start everything), D-20261230-0015-4
        // and -0015-8 (a lock acts at once, entered later), D-20261229-2358-8
        // (a firmware password), and a firmware that lost its Secure Boot
        // keys (roadmap M18.28's card).
        let said = COLD_START.markdown();
        for decided in [
            "No machine asks for a PIN as it starts",
            "servers and routers open their own vaults and start everything they can",
            "except a lock",
            "acts at once wherever it arrives, and is entered later",
            "whoever can start atomos Setup at a machine can wipe it, and atomos cannot \
             prevent that",
            "lost its Secure Boot keys after weeks without power",
            KEPT_APART,
        ] {
            assert!(said.contains(decided), "the card does not say {decided:?}");
        }
    }

    /// Verifies: REQ-STATUS-35. Technique: partition. Oracle: specification.
    #[test]
    fn the_paper_is_kept_in_the_business_apart_and_out_of_a_fire_s_reach() {
        // Oracle: D-20261229-2152-17 ("the emergency sheet kept in the
        // business") and the brief's keeping places: apart from the
        // administrator's computer and from the read access to the copy
        // outside every site, both where a fire of the site does not reach.
        for said in [
            "in the business",
            "apart from every administrator's computer",
            "apart from any access to the project's copies outside its sites",
            "where a fire at the site reaches neither",
            "Whoever holds the paper holds the project.",
        ] {
            assert!(KEPT_APART.contains(said), "{said:?}");
        }
    }

    /// Verifies: REQ-STATUS-34. Technique: partition. Oracle: specification.
    #[test]
    fn no_entry_of_the_cold_start_card_names_a_row_that_carries_only_part_of_it() {
        // Oracle: the roadmap. M20.4 opens the vault by the TPM alone but
        // keeps a passphrase at boot as the recovery path, and does not
        // start everything that can start (D-20261229-2358-6); M7.44
        // restores a cluster as an approved plan, without the waiting
        // period and the objection. A mark by either row would read as
        // built, once the row is done, what it never carried.
        for name in ["Power", "A server waits for the others"] {
            let entry = COLD_START
                .parts
                .iter()
                .flat_map(|part| part.body.entries())
                .find(|entry| entry.name == name)
                .expect("the card has the entry");
            assert_eq!(entry.standing, Standing::Awaits(None), "{name}");
        }
        let said = COLD_START.markdown();
        assert!(said.contains("holds up nothing else. (decided, not built yet)\n"));
        assert!(said.contains("unless another administrator objects. (decided, not built yet)\n"));
        assert!(!said.contains("(roadmap "));
    }

    /// Verifies: REQ-STATUS-34. Technique: partition. Oracle: specification.
    #[test]
    fn what_is_built_is_unmarked_and_what_awaits_says_its_row_or_that_it_is_decided() {
        assert_eq!(Standing::Built.mark(), "");
        assert_eq!(
            Standing::Awaits(Some("M7.44")).mark(),
            " (roadmap M7.44, not built yet)"
        );
        assert_eq!(Standing::Awaits(None).mark(), " (decided, not built yet)");
    }
}
