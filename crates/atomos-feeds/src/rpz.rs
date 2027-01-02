// SPDX-License-Identifier: Apache-2.0

//! The reader of a response policy zone a provider publishes itself --
//! URLhaus's `rpz.txt`, ThreatFox's `threatfox.rpz` -- which the fetcher
//! keeps as it was published, byte for byte, and the resolver reads through
//! a zone of atomos's own that includes it ([`crate::zone::including`]).
//!
//! Since the resolver reads the provider's text itself, the reader admits
//! the one shape a feed of blocked names has, and refuses the whole version
//! on anything else -- above all what would make the resolver do more than
//! refuse a name the feed lists:
//!
//! - `$TTL`, and no other directive: `$INCLUDE` would have the resolver read
//!   a file of the machine's, and `$ORIGIN` put names outside the zone;
//! - the zone's own `SOA` and `NS` at its apex (`@`, or a line that names
//!   no owner after it);
//! - every other record `<name> CNAME .`, with an optional TTL and class:
//!   the name exactly, never a wildcard, never a name written absolute
//!   (outside the zone), never a trigger of another kind (`rpz-ip`,
//!   `rpz-nsdname`, `rpz-client-ip` and the like), and never an action
//!   but "does not exist" -- no passthru, no local data, no redirect.
//!
//! The resolver holds every refusal to NXDOMAIN all the same
//! (`rpz-action-override`), which is the second wall, not the first.

use std::collections::BTreeSet;

use crate::name::{self, Name};

atomos_error::error! {
    /// Why a version is no response policy zone of blocked names.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A line that is not of the shape a feed's zone has.
        #[error("line {line}, {text:?}, is {why}")]
        Line {
            /// Its number, from one.
            line: usize,
            /// What it says, cut to 80 characters.
            text: String,
            /// What about it.
            why: &'static str,
        },
        /// A record's name that no feed lists.
        #[error("line {line} lists no name a feed may")]
        Name {
            /// Its number, from one.
            line: usize,
            /// Why.
            #[source]
            source: name::Error,
        },
        /// No `SOA` at the zone's apex, first of its records.
        #[error("the zone opens with no SOA record of its own")]
        Unopened,
    }
}

/// The most lines one record in parentheses spans: an SOA's, written one
/// field to a line with its comments, takes eight.
const SPANNED: usize = 16;

/// `first`, a record that opens parentheses, joined with the lines of
/// `lines` it goes on over until they close, the parentheses taken away:
/// an SOA's, over a few lines. Each line is looked at once, and a record
/// that runs on past [`SPANNED`] lines is refused, so that a version that
/// opens one and never closes it is read in a time its length bounds.
///
/// # Errors
///
/// [`Error::Line`], as `refused` makes it of the first line, where they
/// never close, close past [`SPANNED`] lines, or nest.
fn joined<'a>(
    mut first: String,
    lines: &mut impl Iterator<Item = (usize, &'a str)>,
    refused: impl Fn(&'static str) -> Error,
) -> Result<String, Error> {
    let mut spanned = 1;
    let mut closed = first.contains(')');
    while !closed {
        let Some((_, more)) = lines.next() else {
            return Err(refused("parentheses that never close"));
        };
        spanned += 1;
        if spanned > SPANNED {
            return Err(refused(
                "a record in parentheses over more lines than an SOA's",
            ));
        }
        let more = uncommented(more);
        // Held as the first line is: what a parser that reads quotes and
        // escapes would read otherwise -- a `)` within them -- is no
        // record of a feed's.
        if more.contains('"') || more.contains('\\') {
            return Err(refused(
                "quoted or escaped text, which no record of a feed's has",
            ));
        }
        closed = more.contains(')');
        first.push(' ');
        first.push_str(more);
    }
    let content = first.replacen('(', " ", 1).replacen(')', " ", 1);
    if content.contains('(') || content.contains(')') {
        return Err(refused("parentheses within parentheses"));
    }
    Ok(content)
}

/// The names `text` blocks, each once, in order.
///
/// # Errors
///
/// [`Error`] at the first line that is not of a feed's zone, and where the
/// zone does not open with its `SOA`.
pub fn read(text: &str) -> Result<Vec<Name>, Error> {
    let mut names = BTreeSet::new();
    let mut opened = false;
    let mut lines = text.lines().enumerate();
    while let Some((index, line)) = lines.next() {
        let refused = |why| Error::Line {
            line: index + 1,
            text: line.chars().take(80).collect(),
            why,
        };
        let mut content = uncommented(line).to_owned();
        if content.trim().is_empty() {
            continue;
        }
        if content.contains('"') || content.contains('\\') {
            return Err(refused(
                "quoted or escaped text, which no record of a feed's has",
            ));
        }
        if let Some(directive) = content.strip_prefix('$') {
            let mut words = directive.split_whitespace();
            match (words.next(), words.next(), words.next()) {
                (Some("TTL"), Some(ttl), None) if ttl.bytes().all(|byte| byte.is_ascii_digit()) => {
                    continue;
                }
                _ => return Err(refused("a directive other than `$TTL <seconds>`")),
            }
        }
        // A record in parentheses goes on until they close: an SOA's.
        if content.contains('(') {
            content = joined(content, &mut lines, refused)?;
        }
        let apex = content.starts_with(char::is_whitespace) || content.starts_with('@');
        let mut words = content.split_whitespace();
        let owner = if content.starts_with(char::is_whitespace) {
            "@"
        } else {
            words.next().unwrap_or("@")
        };
        let rest: Vec<&str> = words
            .skip_while(|word| {
                word.bytes().all(|byte| byte.is_ascii_digit()) || word.eq_ignore_ascii_case("IN")
            })
            .collect();
        let kind = rest.first().map(|kind| kind.to_ascii_uppercase());
        match (apex, kind.as_deref(), &rest[..]) {
            (true, Some("SOA"), [_, _, _, _, _, _, _, _]) if !opened => opened = true,
            (true, Some("NS"), [_, _]) if opened => {}
            (true, ..) => {
                return Err(refused(
                    "a record at the zone's apex other than its one SOA, first, and an NS",
                ));
            }
            (false, Some("CNAME"), [_, "."]) if opened => {
                if owner.ends_with('.') {
                    return Err(refused(
                        "a name written absolute, which is outside the zone",
                    ));
                }
                let listed = name::read(owner).map_err(|source| Error::Name {
                    line: index + 1,
                    source,
                })?;
                if listed
                    .as_text()
                    .rsplit('.')
                    .next()
                    .is_some_and(|last| last.starts_with("rpz-"))
                {
                    return Err(refused(
                        "a trigger other than a name asked: an address, a name server or a \
                         client",
                    ));
                }
                names.insert(listed);
            }
            (false, ..) if !opened => return Err(Error::Unopened),
            (false, ..) => {
                return Err(refused(
                    "a record other than `<name> CNAME .`: a feed's zone says that a name \
                     does not exist, and nothing else",
                ));
            }
        }
    }
    if !opened {
        return Err(Error::Unopened);
    }
    Ok(names.into_iter().collect())
}

/// A line without its comment: what comes before its first `;`.
fn uncommented(line: &str) -> &str {
    line.split_once(';').map_or(line, |(before, _)| before)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{Error, read};

    /// A zone as URLhaus publishes one.
    const URLHAUS: &str = "$TTL 30\n\
        @ SOA rpz.urlhaus.abuse.ch. hostmaster.urlhaus.abuse.ch. 2612141800 300 1800 604800 30\n \
        NS localhost.\n\
        ;\n\
        ; abuse.ch URLhaus Response Policy Zones (RPZ)\n\
        ;\n\
        evil.example.com CNAME . ; Malware download (2026-12-14), see https://urlhaus.abuse.ch/\n\
        Bad.Example.ORG 30 IN CNAME .\n\
        evil.example.com CNAME .\n";

    #[test]
    fn a_feed_s_zone_s_names_are_read_once_each_in_order() {
        let names: Vec<String> = read(URLHAUS)
            .expect("a zone")
            .into_iter()
            .map(|name| name.as_text().to_owned())
            .collect();
        assert_eq!(names, ["bad.example.org", "evil.example.com"]);
        let soa_in_parentheses = "@ IN SOA a. b. (\n 1 ; serial\n 2 3 4 5 )\n@ NS localhost.\n";
        assert_eq!(read(soa_in_parentheses), Ok(Vec::new()));
    }

    #[test]
    fn anything_but_names_that_do_not_exist_refuses_the_version() {
        let refused =
            |records: &str| read(&format!("@ SOA a. b. 1 2 3 4 5\n{records}")).expect_err(records);
        let why = |records: &str| match refused(records) {
            Error::Line { why, .. } => why,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            why("$INCLUDE /etc/shadow\n"),
            "a directive other than `$TTL <seconds>`"
        );
        assert_eq!(
            why("$ORIGIN com.\n"),
            "a directive other than `$TTL <seconds>`"
        );
        assert_eq!(why("$TTL x\n"), "a directive other than `$TTL <seconds>`");
        assert!(why("bank.example CNAME rpz-passthru.\n").contains("nothing else"));
        assert!(why("bank.example CNAME walled.example.\n").contains("nothing else"));
        assert!(why("bank.example A 192.0.2.1\n").contains("nothing else"));
        assert!(why("bank.example TXT \"x\"\n").contains("quoted"));
        assert!(why("32.1.2.0.192.rpz-ip CNAME .\n").contains("a trigger other"));
        assert!(why("ns.example.rpz-nsdname CNAME .\n").contains("a trigger other"));
        assert!(why("bank.example. CNAME .\n").contains("absolute"));
        assert!(why("@ A 192.0.2.1\n").contains("apex"));
        assert!(why("@ SOA a. b. 1 2 3 4 5\n").contains("apex"));
        assert!(why("x.example CNAME . (\n").contains("never close"));
        assert!(why("x.example CNAME . (\n\"a)\"\n").contains("quoted"));
        assert!(why("x.example CNAME . (\n\\)\n").contains("escaped"));
        let long = format!(
            "@ IN SOA a. b. (\n{}1 2 3 4 5 )\n",
            " ; a comment\n".repeat(16)
        );
        assert!(
            why(&long).contains("over more lines than an SOA's"),
            "{}",
            why(&long)
        );
        let at_most = format!(
            "@ IN SOA a. b. (\n{}1 2 3 4 5 )\n",
            " ; a comment\n".repeat(14)
        );
        assert_eq!(read(&at_most), Ok(Vec::new()));
        assert!(why("@ SOA ( ( a. b. 1 2 3 4 5 ) )\n").contains("within"));
        assert_eq!(
            refused("* CNAME .\n").to_string(),
            "line 2 lists no name a feed may"
        );
        assert!(matches!(
            refused("com CNAME .\n"),
            Error::Name { line: 2, .. }
        ));
        assert_eq!(
            refused("a\\.b.example CNAME .\n").to_string(),
            "line 2, \"a\\\\.b.example CNAME .\", is quoted or escaped text, which no record \
             of a feed's has"
        );
    }

    #[test]
    fn a_zone_that_does_not_open_with_its_soa_is_refused() {
        assert_eq!(read(""), Err(Error::Unopened));
        assert_eq!(read("$TTL 30\n; nothing\n"), Err(Error::Unopened));
        assert_eq!(read("evil.example CNAME .\n"), Err(Error::Unopened));
        assert!(read(" NS localhost.\n").is_err());
        assert_eq!(
            Error::Unopened.to_string(),
            "the zone opens with no SOA record of its own"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_name_read_is_one_a_feed_may_list(text in any::<String>()) {
            if let Ok(names) = read(&text) {
                for listed in names {
                    assert_eq!(crate::name::read(listed.as_text()), Ok(listed.clone()));
                }
            }
        }
    }
}
