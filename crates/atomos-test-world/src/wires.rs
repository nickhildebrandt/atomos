// SPDX-License-Identifier: Apache-2.0

//! The wires file (Q-144): which of the prober's cards is on which
//! network, as `atomos test` hands it the prober -- a line each, the
//! network, the hardware address of the prober's card on its wire, and
//! `tagged` or `untagged`, whether the network arrives there under its
//! VLAN id; each field escaped as a field of the world is
//! ([`crate::escape`]). `atomos test` writes it, the prober reads it: one
//! form, here, for both.

use atomos_tsv::{Form, Refused, Unwritable};

use crate::{escape, unescape};

/// The file's columns, in their order: the one form it is read and written
/// by.
const WIRES: Form<3> = Form::new(["network", "card", "tagging"]);

/// The word of a wire that carries its network tagged.
const TAGGED: &str = "tagged";

/// The word of one that carries it untagged.
const UNTAGGED: &str = "untagged";

/// One of the prober's cards, and the network its wire carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wire {
    /// The network, by its name.
    pub network: String,
    /// The hardware address of the prober's card on it, as written.
    pub card: String,
    /// Whether the network arrives on it tagged, under its VLAN id.
    pub tagged: bool,
}

/// A wires file that is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line that is no row of three columns: one missing, empty or one
    /// too many, or one holding a carriage return.
    #[error("the wires file is not one")]
    Form(#[from] Refused),
    /// A line whose third column says neither way.
    #[error("wires, line {line}: {said:?} is neither tagged nor untagged")]
    Tagging {
        /// The line, counting from one.
        line: usize,
        /// What the column says.
        said: String,
    },
}

/// The wires file of `wires`, a line each in their order, each ended by a
/// newline: what [`read`] reads back as the same wires.
///
/// # Errors
///
/// [`Unwritable`] for the first wire with a network or a card that is
/// empty or white space alone, or a network beginning with `#`, which
/// would make the line a table's prose.
pub fn written(wires: &[Wire]) -> Result<String, Unwritable> {
    let mut out = String::new();
    for wire in wires {
        let tagging = if wire.tagged { TAGGED } else { UNTAGGED };
        out.push_str(&WIRES.write([&escape(&wire.network), &escape(&wire.card), tagging])?);
        out.push('\n');
    }
    Ok(out)
}

/// Every wire of the wires file `text`, in its order; a blank line, or one
/// beginning with `#`, is none.
///
/// # Errors
///
/// [`Error`], for the first line that is no row of three columns, or
/// whose third says neither `tagged` nor `untagged`, by its number.
pub fn read(text: &str) -> Result<Vec<Wire>, Error> {
    WIRES
        .rows(text)
        .map(|row| {
            let row = row?;
            let [network, card, tagging] = row.values;
            let tagged = match unescape(tagging).as_str() {
                TAGGED => true,
                UNTAGGED => false,
                said => {
                    return Err(Error::Tagging {
                        line: row.line,
                        said: said.to_owned(),
                    });
                }
            };
            Ok(Wire {
                network: unescape(network),
                card: unescape(card),
                tagged,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_tsv::{Misfit, Refused, Unwritable};
    use proptest::prelude::*;

    use super::{Error, Wire, read, written};

    /// A wire of `network` on `card`, `tagged` or not.
    fn wire(network: &str, card: &str, tagged: bool) -> Wire {
        Wire {
            network: network.to_owned(),
            card: card.to_owned(),
            tagged,
        }
    }

    /// Verifies: C-FORMATS-1. Technique: partition -- a wire tagged, one
    /// untagged, a blank line and a comment between. Oracle: specification
    /// -- a wire is a network, a card and whether it is tagged.
    #[test]
    fn a_wire_is_its_network_its_card_and_whether_it_is_tagged() {
        assert_eq!(
            read(
                "private\t52:54:00:AA:00:01\ttagged\n\n# the uplink\nuplink\t52:54:00:a1:00:00\tuntagged\n"
            ),
            Ok(vec![
                wire("private", "52:54:00:AA:00:01", true),
                wire("uplink", "52:54:00:a1:00:00", false)
            ])
        );
        // Each field escaped as the world's are.
        assert_eq!(
            read("a\\tb\tcard\\\\0\tuntagged\n"),
            Ok(vec![wire("a\tb", "card\\0", false)])
        );
    }

    /// Verifies: C-FORMATS-1. Technique: boundary -- no input, one byte, a
    /// column short, one too many, one empty -- and partition, a word that
    /// is neither way. Oracle: specification -- each refused at its line,
    /// by its column.
    #[test]
    fn a_line_that_is_no_wire_is_refused_at_its_line_by_its_column() {
        assert_eq!(read(""), Ok(Vec::new()));
        assert_eq!(
            read("a"),
            Err(Error::Form(Refused {
                line: 1,
                misfit: Misfit::Missing("card")
            }))
        );
        let refused = read("private\t52:54:00:aa:00:01\ttagged\nprivate\t52:54:00:aa:00:01\n")
            .expect_err("a column short");
        assert_eq!(refused.to_string(), "the wires file is not one");
        assert_eq!(
            std::error::Error::source(&refused).map(ToString::to_string),
            Some("line 2 has no column `tagging`: write it, a tab before it".to_owned())
        );
        assert_eq!(
            read("private\tcard\ttagged\ttagged\n"),
            Err(Error::Form(Refused {
                line: 1,
                misfit: Misfit::Extra {
                    count: 3,
                    extra: "tagged".to_owned()
                }
            }))
        );
        assert_eq!(
            read("private\t\ttagged\n"),
            Err(Error::Form(Refused {
                line: 1,
                misfit: Misfit::Empty("card")
            }))
        );
        let refused = read("uplink\tcard\tuntagged\nprivate\tcard\tmaybe\n").expect_err("maybe");
        assert_eq!(
            refused,
            Error::Tagging {
                line: 2,
                said: "maybe".to_owned()
            }
        );
        assert_eq!(
            refused.to_string(),
            "wires, line 2: \"maybe\" is neither tagged nor untagged"
        );
    }

    /// Verifies: C-FORMATS-1. Technique: partition. Oracle: specification
    /// -- the wires `atomos test` gives the prober, a line each, and a wire
    /// no row may hold refused, never written as another row.
    #[test]
    fn the_wires_are_written_a_line_each() {
        assert_eq!(
            written(&[
                wire("uplink", "52:54:00:a1:00:00", false),
                wire("private", "52:54:00:a1:00:01", true)
            ]),
            Ok(
                "uplink\t52:54:00:a1:00:00\tuntagged\nprivate\t52:54:00:a1:00:01\ttagged\n"
                    .to_owned()
            )
        );
        assert_eq!(written(&[]), Ok(String::new()));
        assert_eq!(
            written(&[wire(" ", "card", false)]),
            Err(Unwritable::Empty("network"))
        );
        assert_eq!(
            written(&[wire("#lan", "card", false)]),
            Err(Unwritable::Prose("network"))
        );
    }

    /// Verifies: C-FORMATS-1. Technique: boundary -- a network's name and a
    /// card of 64 KiB each, on one line. Oracle: round trip -- the format
    /// has no bound on a line's length (a network's name and a card are
    /// any text, the tagging one of two words), so the longest line is
    /// none: one of any length is read back whole and equal, never cut.
    #[test]
    fn a_line_of_any_length_is_read_back_whole() {
        let long = [wire(&"n".repeat(64 * 1024), &"c".repeat(64 * 1024), true)];
        let text = written(&long).expect("written");
        assert_eq!(text.len(), 2 * 64 * 1024 + "\t\ttagged\n".len());
        assert_eq!(read(&text), Ok(long.to_vec()));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: C-FORMATS-1. Technique: property. Oracle: round trip
        /// -- every wires file written is read back as the same wires,
        /// whatever their fields hold.
        #[test]
        fn what_is_written_is_read_back_as_the_same_wires(
            wires in proptest::collection::vec((".{1,12}", ".{1,12}", any::<bool>()), 0..5),
        ) {
            let wires: Vec<Wire> = wires
                .into_iter()
                .map(|(network, card, tagged)| Wire { network, card, tagged })
                .collect();
            if let Ok(text) = written(&wires) {
                prop_assert_eq!(read(&text), Ok(wires));
            }
        }

        /// Verifies: C-FORMATS-1. Technique: property. Oracle: round trip
        /// -- whatever text reads as wires is written back and read again
        /// as the same wires.
        #[test]
        fn whatever_is_read_is_written_and_read_again_as_it_was(
            text in "[a-z#\\\\\t\r\n ]{0,48}(tagged|untagged)?\n?",
        ) {
            if let Ok(wires) = read(&text) {
                let again = written(&wires).expect("a wire read is written");
                prop_assert_eq!(read(&again), Ok(wires));
            }
        }
    }
}
