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

/// Where each network the program protects is stated, a directory of its
/// interface's name each: the runtime directories of the networks' units.
pub const DIRECTORY: &str = "/run/atomos-ingress/protected";

/// The file of a network's directory that states the port.
pub const FILE: &str = "port";

/// A statement that is none.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Not one line ending in a line break.
    #[error("a statement is the port's index and a line break, and this is {0:?}")]
    Unended(String),
    /// A line that is no interface's index.
    #[error("`{0}` is no interface's index: one from 1 to 4294967295")]
    Index(String),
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

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, read, written};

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
    }
}
