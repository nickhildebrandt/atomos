// SPDX-License-Identifier: Apache-2.0

//! `sound`: the machine's sound card is there and offers playback and
//! capture (roadmap M22.33's audio case; decision 0263).
//!
//! ALSA's cards are read from `/proc/asound/cards` ([`read`]) and their PCM
//! devices from `/dev/snd`: `pcmC<card>D<device>p` plays, `...c` captures.
//! The claim holds when a card has both. The acoustic loop -- a tone played
//! on the speakers and found again in what the microphone records -- needs
//! the person's PipeWire, which holds the card for the session, and is not
//! asked here.

use crate::command::Settings;
use crate::machine::Machine;
use crate::record::{Measure, Record, Unit, Verdict};

/// The claim's word.
pub const CLAIM: &str = "sound";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 2] = ["M22.33", "0263"];

/// What ALSA writes where it has no card.
const NONE: &str = "--- no soundcards ---";

/// One of ALSA's cards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// Its number, the `C<n>` of its devices.
    pub number: u32,
    /// Its identifier, `sofhdadsp`.
    pub id: String,
    /// Its driver.
    pub driver: String,
    /// Its short name.
    pub name: String,
    /// Its long name, the line under it.
    pub long_name: String,
}

atomos_error::error! {
    /// Why `/proc/asound/cards` does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A card's line is not `N [id]: driver - name`.
        #[error("line {0} is no card's")]
        Card(usize),
        /// A card's line has no long name under it.
        #[error("the card of line {0} has no long name under it")]
        LongName(usize),
    }
}

/// `text`, the whole of `/proc/asound/cards`, read: each card's line,
/// `%2i [%-15s]: %s - %s`, and its long name indented under it, as
/// ALSA's `snd_card_info_read` writes them.
///
/// # Errors
///
/// [`Error`] where a line does not read so.
pub fn read(text: &str) -> Result<Vec<Card>, Error> {
    let mut cards = Vec::new();
    let mut lines = text.lines().enumerate();
    while let Some((index, line)) = lines.next() {
        let number = index + 1;
        if line.trim().is_empty() || line.trim() == NONE {
            continue;
        }
        let card = (|| {
            let (card, rest) = line.trim_start().split_once(" [")?;
            let (id, rest) = rest.split_once("]: ")?;
            let (driver, name) = rest.split_once(" - ")?;
            Some((card.parse::<u32>().ok()?, id.trim(), driver, name))
        })();
        let (card, id, driver, name) = card.ok_or(Error::Card(number))?;
        let long_name = lines
            .next()
            .map(|(_, line)| line.trim())
            .filter(|line| !line.is_empty())
            .ok_or(Error::LongName(number))?;
        cards.push(Card {
            number: card,
            id: id.to_owned(),
            driver: driver.to_owned(),
            name: name.to_owned(),
            long_name: long_name.to_owned(),
        });
    }
    Ok(cards)
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Record {
    let mut record = Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict: Verdict::Failed,
        measures: Vec::new(),
        evidence: Vec::new(),
    };
    let cards = match machine.text("/proc/asound/cards") {
        Ok(text) => match read(&text) {
            Ok(cards) => cards,
            Err(error) => {
                record.evidence.push(format!(
                    "/proc/asound/cards does not read: {}",
                    atomos_error::said(&error)
                ));
                return record;
            }
        },
        Err(error) => {
            record.verdict = Verdict::Unmet;
            record.evidence.push(format!(
                "the machine has no ALSA: {}",
                atomos_error::said(&error)
            ));
            return record;
        }
    };
    let devices = machine.names("/dev/snd");
    let mut complete = 0;
    for card in &cards {
        let prefix = format!("pcmC{}D", card.number);
        let count = |direction: char| {
            devices
                .iter()
                .filter(|name| name.starts_with(&prefix) && name.ends_with(direction))
                .count()
        };
        let (playback, capture) = (count('p'), count('c'));
        record.evidence.push(format!(
            "card {} [{}] ({}, {}): {playback} playback and {capture} capture devices",
            card.number, card.id, card.driver, card.long_name
        ));
        record.measures.push(Measure::new(
            &format!("card{}-playback", card.number),
            i64::try_from(playback).unwrap_or(i64::MAX),
            Unit::Count,
        ));
        record.measures.push(Measure::new(
            &format!("card{}-capture", card.number),
            i64::try_from(capture).unwrap_or(i64::MAX),
            Unit::Count,
        ));
        if playback > 0 && capture > 0 {
            complete += 1;
        }
    }
    if complete > 0 {
        record.verdict = Verdict::Held;
    } else {
        record
            .evidence
            .push("no card both plays and captures".to_owned());
    }
    record.evidence.push(
        "the acoustic loop is not asked: it needs the person's PipeWire, which holds the card"
            .to_owned(),
    );
    record
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{Card, Error, read, run};
    use crate::command::Settings;
    use crate::machine::Machine;
    use crate::record::Verdict;

    const LAPTOP: &str = " 0 [sofhdadsp      ]: sof-hda-dsp - sof-hda-dsp\n\
                      HP-HPEliteBook65015.6inchG10NotebookPC-SBKPFV3-8B8C\n";

    #[test]
    fn the_laptop_s_card_reads_with_its_long_name() {
        assert_eq!(
            read(LAPTOP),
            Ok(vec![Card {
                number: 0,
                id: "sofhdadsp".to_owned(),
                driver: "sof-hda-dsp".to_owned(),
                name: "sof-hda-dsp".to_owned(),
                long_name: "HP-HPEliteBook65015.6inchG10NotebookPC-SBKPFV3-8B8C".to_owned(),
            }])
        );
        assert_eq!(read("--- no soundcards ---\n"), Ok(Vec::new()));
    }

    #[test]
    fn a_line_alsa_does_not_write_is_refused() {
        assert_eq!(read("garbage\n"), Err(Error::Card(1)));
        assert_eq!(read(" x [a]: b - c\n  d\n"), Err(Error::Card(1)));
        assert_eq!(read("\n 0 [a]: b - c\n"), Err(Error::LongName(2)));
        assert_eq!(read(" 0 [a]: b - c\n   \n"), Err(Error::LongName(1)));
        assert_eq!(Error::Card(4).to_string(), "line 4 is no card's");
    }

    fn laid_out(directory: &std::path::Path, cards: &str, devices: &[&str]) -> Machine {
        let machine = Machine::under(directory);
        std::fs::create_dir_all(machine.path("/proc/asound")).expect("laid out");
        std::fs::create_dir_all(machine.path("/dev/snd")).expect("laid out");
        machine.write("/proc/asound/cards", cards).expect("written");
        for device in devices {
            machine
                .write(&format!("/dev/snd/{device}"), "")
                .expect("written");
        }
        machine
    }

    #[test]
    fn a_card_that_plays_and_captures_holds() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            LAPTOP,
            &[
                "controlC0",
                "pcmC0D0c",
                "pcmC0D0p",
                "pcmC0D3p",
                "pcmC1D0c",
                "timer",
            ],
        );
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Held);
        assert_eq!(record.measures[0].name, "card0-playback");
        assert_eq!(record.measures[0].value, 2);
        assert_eq!(record.measures[1].value, 1);
        assert!(record.evidence[0].starts_with("card 0 [sofhdadsp] (sof-hda-dsp, HP-"));
    }

    #[test]
    fn a_card_that_only_plays_or_unreadable_cards_fail_and_no_alsa_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), LAPTOP, &["pcmC0D0p"]);
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record
                .evidence
                .contains(&"no card both plays and captures".to_owned())
        );
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "garbage\n", &[]);
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(
            record.evidence,
            ["/proc/asound/cards does not read: line 1 is no card's"]
        );
        let record = run(
            &Machine::under(directory.path().join("none")),
            &Settings::default(),
        );
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            [
                "the machine has no ALSA: /proc/asound/cards could not be read: No such file or directory (os error 2)"
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn cards_written_as_alsa_writes_them_read_back(
            cards in proptest::collection::vec(("[a-zA-Z0-9]{1,15}", "[a-z-]{1,12}", "[A-Za-z0-9][A-Za-z0-9 -]{0,19}"), 0..4)
        ) {
            let mut text = String::new();
            for (number, (id, driver, long_name)) in cards.iter().enumerate() {
                write!(
                    text,
                    "{number:2} [{id:<15}]: {driver} - {driver}\n                      {long_name}\n"
                )
                .expect("a string takes it");
            }
            let read = read(&text).expect("reads");
            prop_assert_eq!(read.len(), cards.len());
            for (card, (id, driver, long_name)) in read.iter().zip(&cards) {
                prop_assert_eq!(&card.id, id);
                prop_assert_eq!(&card.driver, driver);
                prop_assert_eq!(card.long_name.as_str(), long_name.trim());
            }
        }
    }
}
