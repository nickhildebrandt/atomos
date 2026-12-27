// SPDX-License-Identifier: Apache-2.0

//! `atomos-release-transport`'s command line, read, and a carry said:
//!
//! - `fetch --identity <key> --known-hosts <file> <builder> <exchange>` --
//!   the builder's request taken into the signer's exchange directory, an
//!   answer still there returned first ([`crate::fetch`]);
//! - `return --identity <key> --known-hosts <file> <builder> <exchange>`
//!   -- the signer's answer brought back ([`crate::give_back`]).
//!
//! `--identity` and `--known-hosts` each once, in either order; the builder
//! `account@host`, never an option.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::{Builder, Error, Fetched, Returned, fetch, give_back};

/// How it is used.
pub const USAGE: &str = "usage: atomos-release-transport fetch|return --identity <key> --known-hosts <file> <builder> <exchange>";

/// A command line, read: a carry, and which way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carry {
    /// Whether it returns the answer, else fetches the request.
    pub returns: bool,
    /// The builder, as the transport's key and its known hosts reach it.
    pub builder: Builder,
    /// The signer's exchange directory.
    pub exchange: PathBuf,
}

/// A command line that is none of the transport's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{USAGE}")]
pub struct Misused;

/// The words after the program's name, read.
///
/// # Errors
///
/// [`Misused`]: no command, another, an option missing, twice or unknown,
/// or not the two operands.
pub fn read(words: &[String]) -> Result<Carry, Misused> {
    let (returns, mut rest) = match words.split_first() {
        Some((command, rest)) if command == "fetch" => (false, rest),
        Some((command, rest)) if command == "return" => (true, rest),
        _ => return Err(Misused),
    };
    let (mut identity, mut known_hosts) = (None, None);
    while let [flag, value, more @ ..] = rest {
        match flag.as_str() {
            "--identity" if identity.is_none() => identity = Some(PathBuf::from(value)),
            "--known-hosts" if known_hosts.is_none() => known_hosts = Some(PathBuf::from(value)),
            _ => break,
        }
        rest = more;
    }
    match (identity, known_hosts, rest) {
        (Some(identity), Some(known_hosts), [destination, exchange])
            if !destination.starts_with('-') && !exchange.starts_with("--") =>
        {
            Ok(Carry {
                returns,
                builder: Builder::Remote {
                    destination: destination.clone(),
                    identity,
                    known_hosts,
                },
                exchange: PathBuf::from(exchange),
            })
        }
        _ => Err(Misused),
    }
}

/// A fetch, or a return where `returns`, of `builder` and `exchange`, at
/// `now`: what it did, said as the journal reads it.
///
/// # Errors
///
/// As [`fetch`] and [`give_back`].
pub fn carried(
    builder: &Builder,
    returns: bool,
    exchange: &Path,
    now: SystemTime,
) -> Result<String, Error> {
    if returns {
        give_back(builder, exchange).map(|returned| match returned {
            Returned::Answer(commit) => format!("returned the answer to {commit}"),
            Returned::Nothing => "no answer to return".to_owned(),
            Returned::Busy => "a fetch or another return holds the exchange".to_owned(),
        })
    } else {
        fetch(builder, exchange, now).map(|fetched| match fetched {
            Fetched::Request(commit) => format!("fetched the request of {commit}"),
            Fetched::Nothing => "the builder offers no request".to_owned(),
            Fetched::Busy => {
                "the last request is still being signed, or another fetch or a return holds the exchange"
                    .to_owned()
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Carry, Misused, USAGE, read};
    use crate::Builder;

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// Verifies: REQ-SIGN-204. Technique: partition of the command line.
    /// Oracle: the program's usage.
    #[test]
    fn each_carry_reads_its_two_options_in_either_order_then_its_operands() {
        let carry = |returns| Carry {
            returns,
            builder: Builder::Remote {
                destination: "t@b".to_owned(),
                identity: PathBuf::from("/i"),
                known_hosts: PathBuf::from("/h"),
            },
            exchange: PathBuf::from("/x"),
        };
        assert_eq!(
            read(&words(&[
                "fetch",
                "--identity",
                "/i",
                "--known-hosts",
                "/h",
                "t@b",
                "/x"
            ])),
            Ok(carry(false))
        );
        assert_eq!(
            read(&words(&[
                "return",
                "--known-hosts",
                "/h",
                "--identity",
                "/i",
                "t@b",
                "/x"
            ])),
            Ok(carry(true))
        );
    }

    /// Verifies: REQ-SIGN-204. Technique: partition of misuses. Oracle: the
    /// program's usage.
    #[test]
    fn a_command_line_that_is_none_of_the_transport_s_is_refused_with_its_usage() {
        // Partition: nothing, another command, an option missing, one given
        // twice, an option where the builder stands, an operand too many.
        for refused in [
            &[][..],
            &["sign", "/x"],
            &["fetch", "t@b", "/x"],
            &["fetch", "--identity", "/i", "t@b", "/x"],
            &[
                "return",
                "--identity",
                "/i",
                "--identity",
                "/i",
                "t@b",
                "/x",
            ],
            &[
                "return",
                "--identity",
                "/i",
                "--known-hosts",
                "/h",
                "-o",
                "/x",
            ],
            &[
                "fetch",
                "--identity",
                "/i",
                "--known-hosts",
                "/h",
                "t@b",
                "--x",
            ],
            &[
                "fetch",
                "--identity",
                "/i",
                "--known-hosts",
                "/h",
                "t@b",
                "/x",
                "/y",
            ],
        ] {
            assert_eq!(read(&words(refused)), Err(Misused), "{refused:?}");
        }
        assert_eq!(atomos_error::said(&Misused), USAGE);
    }
}
