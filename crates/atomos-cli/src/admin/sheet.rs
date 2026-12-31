// SPDX-License-Identifier: Apache-2.0

//! The emergency sheet and the cold-start card on paper (roadmap M18.28;
//! D-20261229-2152-17 and -18): one file of PDF for any printer, written
//! where the recovery key's words are made -- `atomos init`, `atomos key
//! create recovery`, `atomos key rotate recovery`, `atomos admin remove
//! --rotate-recovery`, each by `--blank-sheet-output <file>` -- before the
//! words are shown, so that they are written onto it by hand.
//!
//! The sheet says what it may do, the project's name and domain, its
//! root's fingerprint, where the copy outside every site lies, the day and
//! who printed it, the key's 27 numbered boxes in the recovery engine's one
//! form ([`Presentation::blank_sheet`]) -- empty: the words go in by hand,
//! never through a printer, whose spool keeps what it prints -- and where
//! the paper is kept ([`KEPT_APART`]). The cold-start card follows on pages
//! of its own: its one text, [`COLD_START`], as the manual's page shows it.
//! Both are set by the one PDF writer on pages A4 and Letter both print
//! whole (`atomos_pdf_write::text`), and hold no secret.
//!
//! Each print is recorded in the project's file under `recovery.printed`,
//! signed by the administrator who printed it, with what the sheet says of
//! the project ([`Said::sheet`]); `validate`, `build` and `test` say where
//! the project says otherwise since (`emergency-sheet-outdated`).

use std::path::Path;

use anyhow::{Context as _, Error};
use atomos_pdf_syntax::object::DateTime;
use atomos_pdf_write::image::Information;
use atomos_pdf_write::reopen::OWN;
use atomos_pdf_write::text::{self, Block, TextDocument};
use atomos_recovery::{Presentation, ProjectRecoveryKey};
use atomos_status::card::{COLD_START, Card, KEPT_APART};
use atomos_vault::administrator::{Day, Sheet};

use super::recovery::WORDS;

/// What the sheet says of the project, and of its print.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Said {
    /// The project's name.
    pub(crate) name: String,
    /// The project's domain, where it names one.
    pub(crate) domain: Option<String>,
    /// The fingerprint of the project's root ([`root`]), where it is made.
    pub(crate) root: Option<String>,
    /// The day it is printed.
    pub(crate) on: Day,
    /// The administrator who prints it.
    pub(crate) by: String,
}

impl Said {
    /// What the sheet says of the project `read`, whose file is `project`,
    /// printed today by `by`.
    pub(crate) fn of(project: &Path, read: &atomos_config::project::Project, by: &str) -> Self {
        Self {
            name: read.name.value.clone(),
            domain: read.domain.as_ref().map(|domain| domain.value.clone()),
            root: root(project),
            on: Day::today(),
            by: by.to_owned(),
        }
    }

    /// The print as the administrator signs it, of the recovery key whose
    /// fingerprint is `key`.
    pub(crate) fn sheet(&self, key: String) -> Sheet {
        Sheet {
            key,
            on: self.on,
            name: self.name.clone(),
            domain: self.domain.clone(),
            root: self.root.clone(),
        }
    }
}

/// The fingerprint of the root of the project whose file is `project`, as
/// a browser shows a certificate's: the SHA-256 of its DER, its bytes in
/// upper-case hexadecimal between colons. None where the first build that
/// needs it has not made it, or it does not read here.
pub(crate) fn root(project: &Path) -> Option<String> {
    let file = crate::material::beside(project).join(crate::derived::CA_ROOT_FILE);
    let pem = std::fs::read(file).ok()?;
    let certificate = atomos_cryptography::certificate::Certificate::read_pem(&pem).ok()?;
    Some(atomos_hexadecimal::encode_upper_separated(
        certificate.fingerprint().ok()?,
        ':',
    ))
}

/// The emergency sheet of `said`, for the recovery key of the scope
/// `scope`, and the cold-start card after it, as one file of PDF.
///
/// # Errors
///
/// A text the standard faces cannot set -- a name or a domain of a
/// character outside Latin-1 -- or a file the writer could not prove.
pub(crate) fn papers(said: &Said, scope: &str) -> Result<Vec<u8>, Error> {
    let boxes = Presentation::blank_sheet::<ProjectRecoveryKey>(scope, WORDS)?;
    let mut blocks = sheet(said, &boxes);
    blocks.push(Block::Break);
    blocks.extend(card(&COLD_START));
    let day = format!("D:{}", said.on.to_string().replace('-', ""));
    let created = DateTime::read(day.as_bytes()).context("the day as a date of PDF")?;
    let written = text::write(
        &TextDocument {
            blocks,
            information: Information {
                title: Some(format!("Emergency sheet of {}", said.name)),
                creator: "atomos".to_owned(),
                created,
            },
        },
        &OWN,
    )
    .context("setting the emergency sheet and the cold-start card")?;
    Ok(written.bytes.as_ref().to_vec())
}

/// The sheet of `said`, its boxes `boxes`.
fn sheet(said: &Said, boxes: &Presentation) -> Vec<Block> {
    let mut blocks =
        vec![
        Block::Heading(format!("Emergency sheet of {}", said.name)),
        Block::Paragraph(format!("Printed on {} by {}.", said.on, said.by)),
        Block::Gap,
        Block::Heading("What this sheet may do".to_owned()),
        Block::Paragraph(
            "With the 27 words written on it, this sheet enters a new administrator where every \
             administrator of the project is gone, and opens the project's vault and its \
             backups: an administrator types the words into `atomos admin add --recovery <name>` \
             on their own computer. Each use is recorded in the project's file and said by \
             `atomos validate`, `build` and `test` until an administrator who holds `full` -- \
             the one it entered too -- confirms it. It does nothing else, and nobody and no \
             window ever asks for it."
                .to_owned(),
        ),
        Block::Gap,
        Block::Heading("The project".to_owned()),
        item("Name:", &said.name),
        item(
            "Domain:",
            said.domain.as_deref().unwrap_or("none: the project names none"),
        ),
        item(
            "Root:",
            &said.root.as_deref().map_or_else(
                || {
                    "not made when this sheet was printed: the project's first build that needs \
                     it makes it. A sheet that names it comes with the next recovery key's words; \
                     a sheet for these same words that names it is not built yet (roadmap \
                     M18.66)."
                        .to_owned()
                },
                |root| format!("SHA-256 fingerprint {root}"),
            ),
        ),
        item(
            "Copy outside every site:",
            "none named: the copy of the project outside every site is decided and not built \
             yet",
        ),
        Block::Gap,
        Block::Heading(boxes.title().to_owned()),
        Block::Line(boxes.language()),
        Block::Gap,
    ];
    for row in boxes.rows_text().expose_secret().lines() {
        blocks.push(Block::Line(row.to_owned()));
        blocks.push(Block::Gap);
    }
    blocks.extend([
        Block::Paragraph(
            "The boxes are empty: write each word in by hand, in pen, in its numbered box, as \
             atomos shows it once. No printer prints them, as a printer's spool keeps what it \
             prints, and atomos keeps them nowhere."
                .to_owned(),
        ),
        Block::Paragraph(boxes.notice().to_owned()),
        Block::Gap,
        Block::Heading("Where it is kept".to_owned()),
        Block::Paragraph(KEPT_APART.to_owned()),
    ]);
    blocks
}

/// `text` beside `label`.
fn item(label: &str, text: &str) -> Block {
    Block::Item {
        label: label.to_owned(),
        text: text.to_owned(),
    }
}

/// `card` as its paper says it: its title, its lead, then each part under
/// its heading, each entry as the card lists it
/// ([`atomos_status::card::Part::listed`]) -- the words of
/// [`Card::markdown`], in the paper's form.
fn card(card: &Card) -> Vec<Block> {
    let mut blocks = vec![
        Block::Heading(card.title.to_owned()),
        Block::Paragraph(card.lead.to_owned()),
    ];
    for part in card.parts {
        blocks.push(Block::Gap);
        blocks.push(Block::Heading(part.heading.to_owned()));
        blocks.extend(part.listed().map(|listed| Block::Item {
            text: listed.line(),
            label: listed.label,
        }));
    }
    blocks
}

#[cfg(test)]
mod tests {
    use atomos_pdf_write::reopen::{OWN, Reopen as _};
    use atomos_pdf_write::text::{COLUMNS, lines};
    use atomos_status::card::{COLD_START, KEPT_APART};

    use super::{Said, papers};

    /// What a sheet of the project `office` says, printed by ada, its root
    /// made.
    fn said() -> Said {
        Said {
            name: "office".to_owned(),
            domain: Some("office.example".to_owned()),
            root: Some("AB:CD:EF".to_owned()),
            on: "2026-12-31".parse().expect("a day"),
            by: "ada".to_owned(),
        }
    }

    /// The pages of `said`'s papers, as the one reader of PDF reads them
    /// back from the file's bytes.
    fn pages(said: &Said) -> Vec<Vec<String>> {
        let bytes = papers(said, "office").expect("written");
        let document = OWN.open(bytes.into()).expect("it opens");
        lines(&document).expect("it reads as text")
    }

    /// `lines`, joined by single spaces: what a person reads, the paper's
    /// breaks taken out.
    fn read(lines: &[String]) -> String {
        lines
            .iter()
            .flat_map(|line| line.split_whitespace())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Verifies: REQ-STATUS-39. Technique: partition. Oracle: specification.
    #[test]
    fn the_sheet_holds_every_field_and_empty_boxes_and_the_card_its_own_pages() {
        // Oracle: roadmap M18.28's sheet -- the recovery words in the
        // recovery engine's one form, the root's fingerprint, the copy
        // outside every site, the project's name and domain, the date, what
        // the sheet may do, the keeping places -- and the coordinator's
        // ruling 2 of 2026-12-31: numbered empty boxes, written in by hand,
        // the sheet saying so.
        let pages = pages(&said());
        let card_at = pages
            .iter()
            .position(|page| page.first().map(String::as_str) == Some(COLD_START.title))
            .expect("the card begins a page");
        assert!(card_at > 0);
        let sheet: Vec<String> = pages[..card_at].concat();
        let text = read(&sheet);
        for said in [
            "Emergency sheet of office",
            "Printed on 2026-12-31 by ada.",
            "What this sheet may do",
            "enters a new administrator where every administrator of the project is gone",
            "`atomos admin add --recovery <name>`",
            "Name: office",
            "Domain: office.example",
            "Root: SHA-256 fingerprint AB:CD:EF",
            "Copy outside every site: none named",
            "PROJECT RECOVERY KEY: opens office's machines and backups",
            "Words: English",
            "write each word in by hand, in pen, in its numbered box",
            "Nobody and no window will ask you for these words",
            "Where it is kept",
            &read(&[KEPT_APART.to_owned()]),
        ] {
            assert!(
                text.contains(said),
                "the sheet does not say {said:?}: {text}"
            );
        }
        // Nine rows of three numbered boxes, 1 to 27 in order, each empty.
        let boxes: Vec<&String> = sheet
            .iter()
            .filter(|line| line.contains("_________"))
            .collect();
        assert_eq!(boxes.len(), 9, "{sheet:?}");
        let mut numbers = Vec::new();
        for row in boxes {
            for cell in row.split_whitespace() {
                if cell != "_________" {
                    numbers.push(cell.parse::<usize>().expect("a box's number"));
                }
            }
        }
        assert_eq!(numbers, (1..=27).collect::<Vec<_>>());
        // Every line within the page's columns, every page numbered.
        let count = pages.len();
        for (index, page) in pages.iter().enumerate() {
            assert!(page.iter().all(|line| line.chars().count() <= COLUMNS));
            assert_eq!(
                page.last().map(String::as_str),
                Some(format!("Page {} of {count}", index + 1).as_str())
            );
        }
    }

    /// Verifies: REQ-STATUS-39, REQ-STATUS-33. Technique: partition. Oracle: specification.
    #[test]
    fn the_card_s_paper_says_the_cold_start_card_s_text_and_nothing_else() {
        // Oracle: the brief's test "the card's text equals the manual
        // page's": the card's pages, read back, are its title, its lead,
        // and each part's heading and entries -- each entry's name, text and
        // mark -- as the one text `COLD_START` holds them, and its pages'
        // numbers.
        let pages = pages(&said());
        let card_at = pages
            .iter()
            .position(|page| page.first().map(String::as_str) == Some(COLD_START.title))
            .expect("the card begins a page");
        let count = pages.len();
        let card: Vec<String> = pages[card_at..]
            .iter()
            .enumerate()
            .flat_map(|(index, page)| {
                let number = format!("Page {} of {count}", card_at + index + 1);
                page.iter().filter(move |line| **line != number).cloned()
            })
            .collect();
        let mut expected = vec![COLD_START.title.to_owned(), COLD_START.lead.to_owned()];
        for part in COLD_START.parts {
            expected.push(part.heading.to_owned());
            expected.extend(
                part.listed()
                    .map(|listed| format!("{} {}", listed.label, listed.line())),
            );
        }
        assert_eq!(read(&card), read(&expected));
    }

    /// Verifies: REQ-STATUS-39. Technique: partition. Oracle: specification.
    #[test]
    fn a_sheet_before_the_root_and_without_a_domain_says_so() {
        // Oracle: the coordinator's ruling 2 of 2026-12-31, 3 (b): a sheet
        // printed before the root names none and says that a sheet of the
        // same words that names it is not built yet, roadmap M18.66, in a
        // whole sentence a person reads on the day it is needed.
        let pages = pages(&Said {
            domain: None,
            root: None,
            ..said()
        });
        let text = read(&pages.concat());
        for said in [
            "Domain: none: the project names none",
            "Root: not made when this sheet was printed: the project's first build that needs \
             it makes it.",
            "A sheet that names it comes with the next recovery key's words; a sheet for these \
             same words that names it is not built yet (roadmap M18.66).",
        ] {
            assert!(text.contains(said), "{said:?}: {text}");
        }
    }

    /// Verifies: REQ-STATUS-40. Technique: partition. Oracle: specification.
    #[test]
    fn a_print_is_signed_over_what_the_sheet_says_of_the_project() {
        let sheet = said().sheet("SHA256:abc".to_owned());
        assert_eq!(sheet.key, "SHA256:abc");
        assert_eq!(sheet.name, "office");
        assert_eq!(sheet.domain.as_deref(), Some("office.example"));
        assert_eq!(sheet.root.as_deref(), Some("AB:CD:EF"));
        assert_eq!(sheet.on.to_string(), "2026-12-31");
    }
}
