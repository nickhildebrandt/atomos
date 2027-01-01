// SPDX-License-Identifier: Apache-2.0

//! The statement that the ingress program protects a network (decision
//! 0086).
//!
//! Each network's unit states, once the program protects the network, the
//! port it protects it on (atomos-ingress's `statement` writes it):
//! `<interface>/port` in [`DIRECTORY`], the unit's
//! runtime directory, which systemd takes away with the unit -- the port's
//! index, one line, [`read`] reads it, and the afl target
//! `fuzz/targets/read_protection.rs` feeds it. The boot's assessment holds
//! each network to it (atomos-ingress's `assessment`): a statement naming a port the
//! network is on no more is a port made again since, which the program does
//! not run on yet.
//!
//! A card of a bond whose unit's run the kernel refused states that, and
//! why, for as long as its unit stays done -- until the card goes:
//! `<card>/refused` in [`CARDS`], the card unit's runtime directory by the
//! card's name ([`card_name`](crate::units::card_name)) --
//! the card's index and the reason, one line ([`refusal`], [`read_refusal`]).
//! The claim that the program runs on each card of a bond names it.

/// Where each network the program protects is stated, a directory of its
/// interface's name each: the runtime directories of the networks' units.
pub const DIRECTORY: &str = "/run/atomos-ingress/protected";

/// The file of a network's directory that states the port.
pub const FILE: &str = "port";

/// Where each card of a bond whose unit's run was refused states it, a
/// directory of its name each ([`card_name`](crate::units::card_name)): the runtime directories of the cards'
/// units, which systemd takes away with the unit, as the card goes.
pub const CARDS: &str = "/run/atomos-ingress/cards";

/// The file of a card's directory that states its run's refusal.
pub const REFUSED: &str = "refused";

atomos_error::error! {
    /// A statement that is none.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Not one line ending in a line break.
        #[error("a statement is the port's index and a line break, and this is {0:?}")]
        Unended(String),
        /// A line that is no interface's index.
        #[error("`{0}` is no interface's index: one from 1 to 4294967295")]
        Index(String),
        /// A refusal that is not one line of an index, a tab and a reason.
        #[error("a card's refusal is its index, a tab, why and a line break, and this is {0:?}")]
        Unreasoned(String),
    }
}

/// The port a network's statement names: its index, written as
/// [`written`] writes it.
///
/// # Errors
///
/// [`Error`] where it is not one line, or no index, as the kernel gives
/// them from 1.
pub fn read(text: &str) -> Result<u32, Error> {
    let Some(line) = text.strip_suffix('\n').filter(|line| !line.contains('\n')) else {
        return Err(Error::Unended(text.to_owned()));
    };
    line.parse::<u32>()
        .ok()
        .filter(|index| *index > 0 && index.to_string() == line)
        .ok_or_else(|| Error::Index(line.to_owned()))
}

/// The statement of the port `port`.
#[must_use]
pub fn written(port: u32) -> String {
    format!("{port}\n")
}

/// The statement that the run for the card at the index `card` was
/// refused, and `reason`: the index, a tab and the reason, its line breaks
/// and tabs made spaces, on one line.
#[must_use]
pub fn refusal(card: u32, reason: &str) -> String {
    let reason: String = reason
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    format!("{card}\t{reason}\n")
}

/// The card a refusal names, by its index, and its reason, as [`refusal`]
/// writes them.
///
/// # Errors
///
/// [`Error`] where it is not one line of an index from 1, a tab and a
/// reason.
pub fn read_refusal(text: &str) -> Result<(u32, String), Error> {
    let unreasoned = || Error::Unreasoned(text.to_owned());
    let line = text
        .strip_suffix('\n')
        .filter(|line| !line.contains('\n'))
        .ok_or_else(unreasoned)?;
    let (index, reason) = line.split_once('\t').ok_or_else(unreasoned)?;
    if reason.is_empty() {
        return Err(unreasoned());
    }
    let card = read(&format!("{index}\n"))?;
    Ok((card, reason.to_owned()))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, read, read_refusal, refusal, written};

    /// Verifies: REQ-FIREWALL-221. Technique: partition. Oracle: specification.
    #[test]
    fn a_refusal_is_the_card_s_index_a_tab_and_why_on_one_line() {
        assert_eq!(
            refusal(7, "the kernel refused\nthe link:\tEBUSY"),
            "7\tthe kernel refused the link: EBUSY\n"
        );
        assert_eq!(
            read_refusal("7\tthe kernel refused the link\n"),
            Ok((7, "the kernel refused the link".to_owned()))
        );
        for text in ["7\twhy", "7 why\n", "7\t\n", "7\twhy\n\n"] {
            assert_eq!(
                read_refusal(text),
                Err(Error::Unreasoned(text.to_owned())),
                "{text:?}"
            );
        }
        assert_eq!(read_refusal("0\twhy\n"), Err(Error::Index("0".to_owned())));
        assert_eq!(
            Error::Unreasoned("7".to_owned()).to_string(),
            "a card's refusal is its index, a tab, why and a line break, and this is \"7\""
        );
    }

    #[test]
    fn a_statement_is_the_port_s_index_and_a_line_break() {
        assert_eq!(read("3\n"), Ok(3));
        assert_eq!(read(&written(u32::MAX)), Ok(u32::MAX));
        for text in ["3", "3\n\n", "", "\n3\n"] {
            assert_eq!(read(text), Err(Error::Unended(text.to_owned())), "{text:?}");
        }
        for line in ["0", "03", "+3", "three", "", "4294967296", " 3"] {
            assert_eq!(
                read(&format!("{line}\n")),
                Err(Error::Index(line.to_owned())),
                "{line:?}"
            );
        }
        assert_eq!(
            Error::Unended("3".to_owned()).to_string(),
            "a statement is the port's index and a line break, and this is \"3\""
        );
        assert_eq!(
            Error::Index("0".to_owned()).to_string(),
            "`0` is no interface's index: one from 1 to 4294967295"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_reader_takes_any_input_without_a_panic(text in "\\PC{0,24}") {
            let _ = read(&text);
        }

        #[test]
        fn a_statement_written_is_read_back_as_its_port(port in 1..=u32::MAX) {
            prop_assert_eq!(read(&written(port)), Ok(port));
        }

        #[test]
        fn the_refusal_s_reader_takes_any_input_without_a_panic(text in "\\PC{0,32}") {
            let _ = read_refusal(&text);
        }

        #[test]
        fn a_refusal_written_is_read_back(card in 1..=u32::MAX, reason in "\\PC{1,32}") {
            prop_assert_eq!(read_refusal(&refusal(card, &reason)), Ok((card, reason)));
        }
    }
}
