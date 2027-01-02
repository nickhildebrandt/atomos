// SPDX-License-Identifier: Apache-2.0

//! The open record of a departure (decision 0057: "atomos lists exactly
//! the secrets to change, and changes those it generated itself";
//! "leaving rotates what the leaver could read"; roadmap M18.23): what one
//! who could read the project's vault -- an administrator removed or no
//! longer holding `full`, or a recovery key replaced -- could read, and
//! atomos could not make anew by itself in the same act, kept in the
//! vault beside the entries until each is done.
//!
//! One line a thing left open, after the entries and before the
//! compartments, in the clear as the entries' names are -- so that a
//! command that opens nothing shows it -- and under the vault's seal as
//! every line is, so that a line taken out is a vault that does not open:
//!
//! ```text
//! open entry isp 1 1767225600 SHA256:08lq… bea          <- an entry, its generations up to 1
//! open compartment machines/gw 1767225600 SHA256:08lq… bea
//! open machine gw 1767225600 SHA256:08lq… bea            <- a version from before it runs
//! open peer vpn/phone 1767225600 SHA256:08lq… bea        <- a device given the old key
//! ```
//!
//! after the kind and its subject, the instant of the departure in seconds
//! since the Unix epoch, the fingerprint of the key that left, and the
//! name it was known by -- the rest of the line, which may have spaces:
//! "the recovery key".
//!
//! **Done is a fact, never a word** (decision 0057; the brief
//! leaverrotation's addendum of acts-r7): an entry's line goes by
//! construction when the vault holds no value it kept then -- a value put
//! in anew, its generations up to the one written retired, or an entry
//! atomos made taken out ([`crate::project::Vault`] does it itself); an
//! entry a person put in goes by its new value, or once it is gone from
//! the vault for good: taken out, it stays sealed, out of sight, until its
//! name is set again, as the secret it is still holds where it is used
//! ([`crate::project::Vault::remove`]), or until an administrator's act
//! of its own forgets it as used nowhere any more, as a device goes once
//! it is taken out of the project ([`crate::project::Vault::forget`]):
//! each line it closes is kept as a closed one, who closed it and when
//! signed by their key ([`Closing`]). A
//! compartment's, a machine's and a device's go only when what the machines
//! say proves them done ([`crate::project::Vault::close`]) -- a
//! compartment's once its pools' new encryption root is proven (roadmap
//! M19.40), which nothing proves yet; nothing goes by time. Read without
//! opening the vault, the lines are as the file says them: a line taken out
//! is found by the seal only where the vault is opened.

use std::collections::BTreeSet;

use crate::compartment::Compartment;
use crate::format::Error;
use crate::generation::{Generation, Instant};

/// What an open line starts with.
pub(crate) const OPEN: &str = "open ";

/// What a closed line starts with ([`Closing`]).
pub(crate) const CLOSED: &str = "closed ";

/// What a closing's signature is made for: no signature made for another
/// purpose is one of a closing.
const CLOSING: &str = "atomos-departure-closed";

/// What a departure left open.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    /// An entry whose values up to `through` the one who left could read.
    Entry {
        /// The entry's name.
        name: String,
        /// The latest of its generations the vault kept then.
        through: Generation,
    },
    /// A compartment: a machine's own vault and the passphrase it opens
    /// with (Q-489), which a machine's pools' keys are derived from.
    Compartment(Compartment),
    /// A machine that runs a version from before the departure: built
    /// with what was made anew in its old form, and listing the one who
    /// left among the administrators whose signature it takes.
    Machine(String),
    /// A device outside atomos given a server key made anew: a peer of a
    /// `WireGuard` access, by its network and its name.
    Peer {
        /// The access's network.
        network: String,
        /// The peer's name.
        name: String,
    },
}

impl Subject {
    /// The word its line names its kind by.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Entry { .. } => "entry",
            Self::Compartment(_) => "compartment",
            Self::Machine(_) => "machine",
            Self::Peer { .. } => "peer",
        }
    }

    /// Its words after its kind's, as its line writes them.
    fn written(&self) -> String {
        match self {
            Self::Entry { name, through } => format!("{name} {through}"),
            Self::Compartment(compartment) => compartment.name(),
            Self::Machine(machine) => machine.clone(),
            Self::Peer { network, name } => format!("{network}/{name}"),
        }
    }
}

impl std::fmt::Display for Subject {
    /// As a person reads it: the entry, compartment, machine or device by
    /// its name.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Entry { name, .. } => formatter.write_str(name),
            Self::Compartment(compartment) => write!(formatter, "{compartment}"),
            Self::Machine(machine) => formatter.write_str(machine),
            Self::Peer { network, name } => write!(formatter, "{name} of {network}"),
        }
    }
}

/// One who left: the fingerprint of the key that could open the vault, and
/// the name it was known by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Leaver {
    /// The key's fingerprint, `SHA256:…`.
    pub fingerprint: String,
    /// An administrator's name, or "the recovery key".
    pub name: String,
}

/// One thing a departure left open: what, whose departure, and since when.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Open {
    /// What is open.
    pub subject: Subject,
    /// The instant of the departure, in seconds since the Unix epoch.
    pub since: Instant,
    /// Who left.
    pub leaver: Leaver,
}

impl Open {
    /// Its line, without its end.
    pub(crate) fn line(&self) -> String {
        format!(
            "{OPEN}{} {} {} {} {}",
            self.subject.word(),
            self.subject.written(),
            self.since,
            self.leaver.fingerprint,
            self.leaver.name
        )
    }

    /// The open thing a line says after [`OPEN`].
    pub(crate) fn read(line: &str) -> Result<Self, Error> {
        let damaged = || Error::Damaged {
            what: format!(
                "the line {:?} is not an open thing's: its kind -- entry, compartment, machine \
                 or peer -- what it is, the instant of the departure, the fingerprint and the \
                 name of who left",
                format!("{OPEN}{line}")
            ),
        };
        let (kind, rest) = line.split_once(' ').ok_or_else(damaged)?;
        let (subject, rest) = match kind {
            "entry" => {
                let (name, rest) = rest.split_once(' ').ok_or_else(damaged)?;
                let (through, rest) = rest.split_once(' ').ok_or_else(damaged)?;
                crate::usable_name(name)?;
                let through = crate::project::decimal(through)
                    .and_then(Generation::of)
                    .ok_or_else(damaged)?;
                let name = name.to_owned();
                (Subject::Entry { name, through }, rest)
            }
            "compartment" => {
                let (name, rest) = rest.split_once(' ').ok_or_else(damaged)?;
                (Subject::Compartment(Compartment::named(name)?), rest)
            }
            "machine" => {
                let (name, rest) = rest.split_once(' ').ok_or_else(damaged)?;
                crate::usable_name(name)?;
                (Subject::Machine(name.to_owned()), rest)
            }
            "peer" => {
                let (both, rest) = rest.split_once(' ').ok_or_else(damaged)?;
                let (network, name) = both.split_once('/').ok_or_else(damaged)?;
                crate::usable_name(network)?;
                crate::usable_name(name)?;
                let (network, name) = (network.to_owned(), name.to_owned());
                (Subject::Peer { network, name }, rest)
            }
            _ => return Err(damaged()),
        };
        let mut words = rest.splitn(3, ' ');
        let (Some(since), Some(fingerprint), Some(name)) =
            (words.next(), words.next(), words.next())
        else {
            return Err(damaged());
        };
        let since = crate::project::decimal(since).ok_or_else(damaged)?;
        let keyed = fingerprint
            .strip_prefix("SHA256:")
            .is_some_and(|digest| !digest.is_empty());
        if !keyed || name.is_empty() || name.trim() != name {
            return Err(damaged());
        }
        Ok(Self {
            subject,
            since,
            leaver: Leaver {
                fingerprint: fingerprint.to_owned(),
                name: name.to_owned(),
            },
        })
    }
}

/// A line a departure left open, closed by an administrator's act rather
/// than by a fact the vault or the machines read -- an entry a person took
/// out, said to be used nowhere any more (the coordinator's ruling of
/// 2027-01-01 on leaverrotation's interdiff5, decision 1): what was open,
/// when it was closed, and who closed it, signed by their key over all of
/// it, and kept in the vault's record like the open line it was.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Closing {
    /// What was open.
    pub open: Open,
    /// When it was closed, in seconds since the Unix epoch.
    pub at: Instant,
    /// Who closed it: their key's fingerprint, and the name the project
    /// knows them by.
    pub by: Leaver,
    /// Their signature over the line without it, for a closing, as the
    /// line holds it, its armour's inside alone: checked as the line is
    /// read, and made as it is closed.
    pub signature: String,
}

impl Closing {
    /// `open` closed at `at` by the administrator `name` with their key
    /// `key`, which signs it.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] where `name` is empty, has space around it or a
    /// line's end or tab in it, and [`Error::Unsigned`] where the key
    /// cannot sign.
    pub(crate) fn made(
        open: Open,
        at: Instant,
        (key, name): (&crate::administrator::PrivateKey, &str),
    ) -> Result<Self, Error> {
        named(name)?;
        let public = key.public().map_err(Box::new)?;
        let by = Leaver {
            fingerprint: public.fingerprint(),
            name: name.to_owned(),
        };
        let unsigned = Self::unsigned(&open, at, &by);
        let signature = crate::administrator::Signature::made(key, CLOSING, unsigned.as_bytes())
            .map_err(Box::new)?
            .encoded();
        Ok(Self {
            open,
            at,
            by,
            signature,
        })
    }

    /// The line of `open` closed at `at` by `by`, without its signature:
    /// what the signature is over.
    fn unsigned(open: &Open, at: Instant, by: &Leaver) -> String {
        let said = open.line();
        let said = said.strip_prefix(OPEN).unwrap_or(&said);
        format!("{CLOSED}{said}\t{at} {} {}", by.fingerprint, by.name)
    }

    /// Its line, without its end: the open line's words, a tab, and the
    /// closing's -- when, whose key, the signature and the name, last, as a
    /// name may have spaces in it, as the open line's last may.
    pub(crate) fn line(&self) -> String {
        let said = self.open.line();
        let said = said.strip_prefix(OPEN).unwrap_or(&said);
        format!(
            "{CLOSED}{said}\t{} {} {} {}",
            self.at, self.by.fingerprint, self.signature, self.by.name
        )
    }

    /// The closing a line says after [`CLOSED`], its signature checked: made
    /// by the key it names, over the line, for a closing.
    pub(crate) fn read(line: &str) -> Result<Self, Error> {
        let damaged = |why: &str| Error::Damaged {
            what: format!(
                "the line {:?} is not a closed thing's -- an open thing's words, a tab, the \
                 instant it was closed, the fingerprint of whose key closed it, their signature \
                 and their name: {why}",
                format!("{CLOSED}{line}")
            ),
        };
        let (said, closing) = line
            .split_once('\t')
            .ok_or_else(|| damaged("it has no tab"))?;
        let open = Open::read(said)?;
        let mut words = closing.splitn(4, ' ');
        let (Some(at), Some(fingerprint), Some(signature), Some(name)) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            return Err(damaged("it lacks a word"));
        };
        let at = crate::project::decimal(at).ok_or_else(|| damaged("its instant is no number"))?;
        named(name)?;
        let by = Leaver {
            fingerprint: fingerprint.to_owned(),
            name: name.to_owned(),
        };
        let signed = crate::administrator::Signature::unarmoured(signature)
            .map_err(|error| damaged(&atomos_error::said(&error)))?;
        if signed.signer().fingerprint() != by.fingerprint {
            return Err(damaged(
                "its signature is another key's than the one it names",
            ));
        }
        signed
            .verify(CLOSING, Self::unsigned(&open, at, &by).as_bytes())
            .map_err(|error| damaged(&atomos_error::said(&error)))?;
        Ok(Self {
            open,
            at,
            by,
            signature: signature.to_owned(),
        })
    }
}

/// Refused where `name`, an administrator's who closes a line, is empty,
/// has space around it, or a tab or a line's end in it: the closed line
/// ends with it.
fn named(name: &str) -> Result<(), Error> {
    if name.is_empty() || name.trim() != name || name.contains(['\t', '\n', '\r']) {
        return Err(Error::Damaged {
            what: format!("{name:?} is no name a closed line can end with"),
        });
    }
    Ok(())
}

/// Everything departures left open, each thing once for each who left,
/// and what an administrator closed of it by their act ([`Closing`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Record(BTreeSet<Open>, BTreeSet<Closing>);

impl Record {
    /// Each open thing, in the order of its subject.
    pub fn iter(&self) -> impl Iterator<Item = &Open> {
        self.0.iter()
    }

    /// Whether nothing is open.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Each line an administrator closed by their act, in the order of
    /// what was open.
    pub fn closings(&self) -> impl Iterator<Item = &Closing> {
        self.1.iter()
    }

    /// Whether it has no line at all, open or closed.
    pub(crate) fn has_no_line(&self) -> bool {
        self.0.is_empty() && self.1.is_empty()
    }

    /// `read`, a closed line of the file, kept -- refused where it is there
    /// twice.
    pub(crate) fn read_closing(&mut self, read: Closing) -> Result<(), Error> {
        let line = read.line();
        if !self.1.insert(read) {
            return Err(Error::Damaged {
                what: format!("the line {line:?} is in it twice"),
            });
        }
        Ok(())
    }

    /// Every open line `done` says is done closed by `closing` of it, made
    /// of each ([`Closing::made`]) before anything is taken away. Answers
    /// how many.
    ///
    /// # Errors
    ///
    /// As `closing`: nothing is changed.
    pub(crate) fn closed_by(
        &mut self,
        done: impl Fn(&Open) -> bool,
        closing: impl Fn(Open) -> Result<Closing, Error>,
    ) -> Result<usize, Error> {
        let made = self
            .0
            .iter()
            .filter(|open| done(open))
            .cloned()
            .map(closing)
            .collect::<Result<Vec<_>, _>>()?;
        self.0.retain(|open| !done(open));
        let closed = made.len();
        self.1.extend(made);
        Ok(closed)
    }

    /// `open` kept: once, however often it is said.
    pub(crate) fn opened(&mut self, open: Open) {
        self.0.insert(open);
    }

    /// `read`, a line of the file, kept -- refused where it is there twice.
    pub(crate) fn read_into(&mut self, read: Open) -> Result<(), Error> {
        let line = read.line();
        if !self.0.insert(read) {
            return Err(Error::Damaged {
                what: format!("the line {line:?} is in it twice"),
            });
        }
        Ok(())
    }

    /// Every line, each with its end: the open ones, then the closed.
    pub(crate) fn lines(&self) -> String {
        self.0
            .iter()
            .map(Open::line)
            .chain(self.1.iter().map(Closing::line))
            .map(|line| line + "\n")
            .collect()
    }

    /// Every open thing `done` says is done taken away. Answers how many.
    pub(crate) fn closed(&mut self, done: impl Fn(&Open) -> bool) -> usize {
        let before = self.0.len();
        self.0.retain(|open| !done(open));
        before - self.0.len()
    }

    /// Every open line of the entry `from` said again of the name `to` it
    /// is given ([`crate::project::Vault::rename`]); every other line as it
    /// is.
    pub(crate) fn renamed(&mut self, from: &str, to: &str) {
        for open in std::mem::take(&mut self.0) {
            let open = match open.subject {
                Subject::Entry { name, through } if name == from => Open {
                    subject: Subject::Entry {
                        name: to.to_owned(),
                        through,
                    },
                    since: open.since,
                    leaver: open.leaver,
                },
                subject => Open { subject, ..open },
            };
            self.0.insert(open);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Closing, Leaver, Open, Record, Subject};
    use crate::compartment::Compartment;
    use crate::generation::Generation;

    fn bea() -> Leaver {
        Leaver {
            fingerprint: "SHA256:abc".to_owned(),
            name: "bea".to_owned(),
        }
    }

    /// Verifies: REQ-VAULT-176. Technique: round trip over every kind of
    /// subject. Oracle: the line form the module documents.
    #[test]
    fn every_kind_of_open_thing_reads_back_as_it_was_written() {
        let subjects = [
            Subject::Entry {
                name: "isp".to_owned(),
                through: Generation::of(2).expect("a generation"),
            },
            Subject::Compartment(Compartment::machine("gw").expect("a machine's")),
            Subject::Machine("gw".to_owned()),
            Subject::Peer {
                network: "vpn".to_owned(),
                name: "phone".to_owned(),
            },
        ];
        let lines = [
            "open entry isp 2 60 SHA256:abc bea",
            "open compartment machines/gw 60 SHA256:abc bea",
            "open machine gw 60 SHA256:abc bea",
            "open peer vpn/phone 60 SHA256:abc bea",
        ];
        for (subject, line) in subjects.into_iter().zip(lines) {
            let open = Open {
                subject,
                since: 60,
                leaver: bea(),
            };
            assert_eq!(open.line(), line);
            let read = Open::read(line.strip_prefix(super::OPEN).expect("open")).expect("read");
            assert_eq!(read, open);
        }
        // A name with spaces, last: the recovery key's.
        let recovery = Open::read("machine gw 60 SHA256:abc the recovery key").expect("read");
        assert_eq!(recovery.leaver.name, "the recovery key");
        assert_eq!(recovery.subject.to_string(), "gw");
    }

    /// Technique: partition of malformed lines. Oracle: the line form.
    #[test]
    fn a_line_that_is_no_open_thing_s_is_refused() {
        for line in [
            "",
            "entry",
            "entry isp",
            "entry isp 0 60 SHA256:abc bea",
            "entry isp 01 60 SHA256:abc bea",
            "entry is_p! 1 60 SHA256:abc bea",
            "entry isp 1 sixty SHA256:abc bea",
            "entry isp 1 60 MD5:abc bea",
            "entry isp 1 60 SHA256: bea",
            "entry isp 1 60 SHA256:abc",
            "entry isp 1 60 SHA256:abc  bea",
            "machine gw 60",
            "peer vpn 60 SHA256:abc bea",
            "compartment gw 60 SHA256:abc bea",
            "pool gw 60 SHA256:abc bea",
        ] {
            assert!(Open::read(line).is_err(), "{line:?}");
        }
    }

    /// Verifies: M18.23 (R3-2). Technique: partition of closed lines -- one
    /// made and read back, one a word short, one whose signature is none,
    /// one whose instant is no number -- and of the names a closing is made
    /// with. Oracle: the closed line's form the module documents, `closed
    /// <open line's words>\t<instant> <fingerprint> <signature> <name>`,
    /// each word read and its signature checked before it is kept.
    #[test]
    fn a_closed_line_short_of_a_word_or_of_its_signature_is_refused() {
        let key = crate::administrator::PrivateKey::generate().expect("a key");
        let open = Open {
            subject: Subject::Machine("gw".to_owned()),
            since: 60,
            leaver: bea(),
        };
        let made = Closing::made(open, 120, (&key, "ada")).expect("signed");
        let line = made.line();
        let said = line.strip_prefix(super::CLOSED).expect("closed");
        assert_eq!(Closing::read(said).expect("read"), made);
        let (fingerprint, signature) = (&made.by.fingerprint, &made.signature);
        for (line, why) in [
            (
                format!("machine gw 60 SHA256:abc bea\t120 {fingerprint} {signature}"),
                "it lacks a word",
            ),
            (
                format!("machine gw 60 SHA256:abc bea\t120 {fingerprint} AAAA ada"),
                "is not a closed thing's",
            ),
            (
                format!("machine gw 60 SHA256:abc bea\t120 {fingerprint} !! ada"),
                "is not a closed thing's",
            ),
            (
                format!("machine gw 60 SHA256:abc bea\tsoon {fingerprint} {signature} ada"),
                "its instant is no number",
            ),
        ] {
            let refused = atomos_error::said(&Closing::read(&line).expect_err("refused"));
            assert!(refused.contains(why), "{line:?}: {refused}");
        }
        for name in ["", " ada", "ada\tbea"] {
            assert!(
                Closing::made(made.open.clone(), 120, (&key, name)).is_err(),
                "{name:?}"
            );
        }
    }

    /// Technique: state transition of the record. Oracle: each thing once,
    /// closed by its subject, an entry's lines said again of its new name.
    #[test]
    fn the_record_keeps_each_thing_once_and_closes_by_subject() {
        let mut record = Record::default();
        let entry = |name: &str| Open {
            subject: Subject::Entry {
                name: name.to_owned(),
                through: Generation::FIRST,
            },
            since: 60,
            leaver: bea(),
        };
        record.opened(entry("isp"));
        record.opened(entry("isp"));
        assert_eq!(record.iter().count(), 1);
        assert!(record.read_into(entry("isp")).is_err());
        record.opened(entry("wlan"));
        record.renamed("isp", "office");
        assert_eq!(
            record.lines(),
            "open entry office 1 60 SHA256:abc bea\nopen entry wlan 1 60 SHA256:abc bea\n"
        );
        assert_eq!(record.closed(|open| open == &entry("office")), 1);
        record.opened(entry("isp"));
        let closed = record
            .closed(|open| matches!(&open.subject, Subject::Entry { name, .. } if name == "wlan"));
        assert_eq!(closed, 1);
        assert!(!record.is_empty());
        assert_eq!(record.closed(|_| true), 1);
        assert!(record.is_empty());
    }
}
