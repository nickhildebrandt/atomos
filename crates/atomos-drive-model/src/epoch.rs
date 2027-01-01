// SPDX-License-Identifier: Apache-2.0

//! Epochs, the log's side (drivestudy-report.md §4.3, §4.11): a space's log
//! put back -- restored from a backup, or taken over by another site --
//! opens a new epoch, whose first entry is a signed statement naming the
//! last checkpoint it holds, its [`Opening`]. Two kinds sign one: an
//! administrator's after a restore or a declaration of lost sites, and,
//! after a promotion where a majority of the sites remains, the certified
//! take the sites' majority makes by itself, where no administrator acts
//! (D-20261227-1930; D-20261230-1133-7). Its signature is opaque here, as
//! every signature is: whether it holds is the caller's [`Vouching`].
//!
//! **What a device accepts** is a pure function, [`accept`]: in its epoch,
//! the log it saw last or a longer one that extends it, as an RFC 9162
//! consistency proof shows; a log older than the last checkpoint it saw,
//! or forked from it, only with an opening of a later epoch that a signer
//! of its kind vouches for and that the log extends. Anything else is
//! refused, typed, so that neither a server put back nor a forked one
//! makes a device take a node's absence for a delete. What the device does
//! in a new epoch -- what it holds beyond the checkpoint uploaded again and
//! said -- is its own side (40-drivemodel2).
//!
//! An opening is a statement of the ledger `atomos-drive`, kind `epoch`:
//! `space`, `epoch`, `after` (the checkpoint it keeps, as an entry writes
//! one) and `opener` -- `administrator restore`, `administrator
//! declaration` or `take`.

use std::fmt;
use std::str::FromStr;

use atomos_ledger::hash::Hash;
use atomos_ledger::proof;
use atomos_statement::{Field, Malformed, Namespace, Statement};

use crate::entry::LEDGER;
use crate::identifier::{Seen, Space, Unread, decimal};
use crate::sealed::Signature;

/// The kind of an opening, in the ledger's namespace.
pub const KIND: &str = "epoch";

/// An epoch of a space's log: nought from its making, one more with each
/// opening.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Epoch(pub u32);

impl fmt::Display for Epoch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl FromStr for Epoch {
    type Err = Unread;

    fn from_str(text: &str) -> Result<Self, Unread> {
        let holds = "epoch";
        let count = decimal(text, holds)?;
        u32::try_from(count).map(Self).map_err(|_| Unread { holds })
    }
}

/// Why an administrator opens an epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cause {
    /// The space's log was restored from a backup.
    Restore,
    /// Lost sites were declared where no majority of them remains
    /// (D-20261227-1930).
    Declaration,
}

/// Who signs an opening: one type, its two kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Opener {
    /// An administrator, after a restore or a declaration.
    Administrator(Cause),
    /// The certified take of the sites' majority, after a promotion.
    Take,
}

impl Opener {
    /// Every opener.
    pub const ALL: [Opener; 3] = [
        Opener::Administrator(Cause::Restore),
        Opener::Administrator(Cause::Declaration),
        Opener::Take,
    ];

    /// Its words, as an `opener` field writes them.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Opener::Administrator(Cause::Restore) => "administrator restore",
            Opener::Administrator(Cause::Declaration) => "administrator declaration",
            Opener::Take => "take",
        }
    }
}

impl FromStr for Opener {
    type Err = Unread;

    fn from_str(word: &str) -> Result<Self, Unread> {
        Opener::ALL
            .into_iter()
            .find(|opener| opener.word() == word)
            .ok_or(Unread { holds: "opener" })
    }
}

/// An epoch's first entry: the statement that opens it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opening {
    /// The space whose log it opens.
    pub space: Space,
    /// The epoch it opens.
    pub epoch: Epoch,
    /// The last checkpoint the log it opens keeps.
    pub after: Seen,
    /// Who signs it.
    pub opener: Opener,
}

atomos_error::error! {
    /// Why a statement is no opening.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A statement of another ledger or kind.
        #[error("the statement is no opening of an epoch of the drive's ledger ({LEDGER}/{KIND})")]
        Namespace,
        /// A field that is not the one an opening writes there.
        #[error("field {place} of the opening is not `{expected}`, which an opening writes there")]
        Order {
            /// Its place among the fields, from one.
            place: usize,
            /// What an opening writes there: a key, or its end.
            expected: &'static str,
        },
        /// A value its field does not hold.
        #[error("the opening's `{key}` holds no {holds}")]
        Value {
            /// The field.
            key: &'static str,
            /// What it should hold.
            holds: &'static str,
        },
    }
}

/// The fields an opening writes, in their order.
const FIELDS: [&str; 4] = ["space", "epoch", "after", "opener"];

impl Opening {
    /// The statement it is.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for nothing an opening holds: every value it writes is
    /// one a field holds.
    pub fn statement(&self) -> Result<Statement, Malformed> {
        let values = [
            self.space.to_string(),
            self.epoch.to_string(),
            self.after.to_string(),
            self.opener.word().to_owned(),
        ];
        let mut fields = Vec::with_capacity(FIELDS.len());
        for (key, value) in FIELDS.into_iter().zip(&values) {
            fields.push(Field::new(key, value)?);
        }
        Ok(Statement::new(Namespace::new(LEDGER, KIND)?, fields))
    }

    /// The opening `statement` is.
    ///
    /// # Errors
    ///
    /// [`Error::Namespace`] for a statement of another ledger or kind,
    /// [`Error::Order`] for a field out of its place or left over, and
    /// [`Error::Value`] for a value its field does not hold.
    pub fn read(statement: &Statement) -> Result<Opening, Error> {
        let namespace = statement.namespace();
        if namespace.ledger() != LEDGER || namespace.kind() != KIND {
            return Err(Error::Namespace);
        }
        let fields = statement.fields();
        for (place, expected) in FIELDS.into_iter().enumerate() {
            if fields.get(place).map(Field::key) != Some(expected) {
                return Err(Error::Order {
                    place: place + 1,
                    expected,
                });
            }
        }
        if fields.len() > FIELDS.len() {
            return Err(Error::Order {
                place: FIELDS.len() + 1,
                expected: "the opening's end",
            });
        }
        let value = |place: usize| fields[place].value();
        let refused = |key: &'static str| move |Unread { holds }| Error::Value { key, holds };
        Ok(Opening {
            space: value(0).parse().map_err(refused("space"))?,
            epoch: value(1).parse().map_err(refused("epoch"))?,
            after: value(2).parse().map_err(refused("after"))?,
            opener: value(3).parse().map_err(refused("opener"))?,
        })
    }
}

/// Whether an opening's signature is its kind's signer's: an administrator
/// of the project's register who may open an epoch, or the sites'
/// certified take (40-drivecrypt and the sites' blocks hold the keys).
pub trait Vouching {
    /// Whether `signature` over `opening` is by a signer of its kind.
    fn vouches(&self, opening: &Opening, signature: &Signature) -> bool;
}

/// What a device holds of a space's log: the epoch it is in and the last
/// checkpoint it saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// Its epoch.
    pub epoch: Epoch,
    /// The last checkpoint it saw.
    pub seen: Seen,
}

/// A log a server offers a device: its epoch, its head, the proof that it
/// extends the checkpoint it is held to -- the device's, or a new epoch's
/// opening's -- and, where it is of a later epoch, that epoch's opening and
/// its signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Offered<'a> {
    /// The epoch the log is in.
    pub epoch: Epoch,
    /// Its head.
    pub head: Seen,
    /// The consistency proof (RFC 9162 section 2.1.4) from the checkpoint
    /// it is held to up to its head.
    pub proof: &'a [Hash],
    /// The opening of its epoch, and the opening's signature.
    pub opening: Option<(&'a Opening, &'a Signature)>,
}

/// What a device takes the log as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accepted {
    /// The log it saw.
    Same,
    /// A longer log that extends it.
    Longer,
    /// A new epoch, which keeps the log up to `kept`: what the device holds
    /// beyond it is uploaded again.
    Opened {
        /// The epoch.
        epoch: Epoch,
        /// The checkpoint the epoch keeps.
        kept: Seen,
    },
}

atomos_error::error! {
    /// Why a device refuses a log.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refused {
        /// Older than the last checkpoint the device saw, without an opening.
        #[error(
            "the log holds {offered} entries, fewer than the {held} the device saw, and opens no epoch"
        )]
        Older {
            /// The entries the device saw.
            held: u64,
            /// The entries the log holds.
            offered: u64,
        },
        /// Not an extension of the checkpoint it is held to: a fork.
        #[error("the log does not extend the checkpoint it is held to: it is forked")]
        Forked,
        /// Of another epoch than the device's without its opening, or of
        /// another than its opening opens.
        #[error("the log is of an epoch no opening it carries opens")]
        Unopened,
        /// An opening of another space.
        #[error("the opening is of another space")]
        Space,
        /// An opening of an epoch the device is in or has left.
        #[error("the opening is of epoch {opens}, which the device is in or has left")]
        Replayed {
            /// The epoch it opens.
            opens: Epoch,
        },
        /// An opening no signer of its kind vouches for.
        #[error("no signer of the opening's kind vouches for it")]
        Unvouched,
    }
}

/// Whether the log of `head` extends `first` by `proof`: every log extends
/// the empty one by no proof, and an empty log has the empty one's root.
fn extends(first: Seen, head: Seen, proof: &[Hash]) -> bool {
    if first.size == 0 {
        return proof.is_empty() && (head.size > 0 || head.root == first.root);
    }
    proof::verify_consistency(first.size, head.size, &first.root, &head.root, proof).is_ok()
}

/// Whether a device that holds `held` of `space`'s log takes the log
/// `offered`, with `vouching` saying whose an opening's signature is.
///
/// # Errors
///
/// In its epoch: [`Refused::Older`] for a log older than it saw,
/// [`Refused::Forked`] for one that does not extend it, and
/// [`Refused::Unopened`] for a log of another epoch without its opening.
/// With an opening: [`Refused::Space`] for another space's,
/// [`Refused::Replayed`] for one of an epoch it is in or has left,
/// [`Refused::Unopened`] for one of another epoch than the log's,
/// [`Refused::Unvouched`] for one nobody of its kind signed, and
/// [`Refused::Forked`] for a log that does not extend its checkpoint by the
/// opening at least.
pub fn accept(
    space: Space,
    held: &Held,
    offered: &Offered<'_>,
    vouching: &impl Vouching,
) -> Result<Accepted, Refused> {
    let Some((opening, signature)) = offered.opening else {
        if offered.epoch != held.epoch {
            return Err(Refused::Unopened);
        }
        if offered.head.size < held.seen.size {
            return Err(Refused::Older {
                held: held.seen.size,
                offered: offered.head.size,
            });
        }
        if !extends(held.seen, offered.head, offered.proof) {
            return Err(Refused::Forked);
        }
        return Ok(if offered.head == held.seen {
            Accepted::Same
        } else {
            Accepted::Longer
        });
    };
    if opening.space != space {
        return Err(Refused::Space);
    }
    if opening.epoch <= held.epoch {
        return Err(Refused::Replayed {
            opens: opening.epoch,
        });
    }
    if opening.epoch != offered.epoch {
        return Err(Refused::Unopened);
    }
    if !vouching.vouches(opening, signature) {
        return Err(Refused::Unvouched);
    }
    if offered.head.size <= opening.after.size
        || !extends(opening.after, offered.head, offered.proof)
    {
        return Err(Refused::Forked);
    }
    Ok(Accepted::Opened {
        epoch: opening.epoch,
        kept: opening.after,
    })
}

#[cfg(test)]
mod tests {
    use atomos_statement::{Field, Namespace, Statement};

    use super::{Cause, Epoch, Error, KIND, Opener, Opening};
    use crate::entry::LEDGER;
    use crate::identifier::{Seen, Space};

    /// An opening by `opener`.
    fn opening(opener: Opener) -> Opening {
        Opening {
            space: Space(3),
            epoch: Epoch(2),
            after: Seen {
                size: 7,
                root: [1; 32],
            },
            opener,
        }
    }

    /// Verifies: REQ-DRIVE-13. Technique: partition. Oracle: relation.
    #[test]
    fn an_opening_of_each_kind_reads_back_as_it_was_written() {
        // Technique: equivalence partitioning, one class per opener;
        // oracle: the opening itself, and the form the module writes.
        for opener in Opener::ALL {
            let statement = opening(opener).statement().expect("a statement");
            assert_eq!(Opening::read(&statement), Ok(opening(opener)));
            assert_eq!(opener.word().parse(), Ok(opener));
        }
        let text = opening(Opener::Administrator(Cause::Declaration))
            .statement()
            .expect("a statement")
            .bytes();
        let expected = format!(
            "atomos-statement\nnamespace atomos-drive/epoch\nspace {:032x}\nepoch 2\nafter 7 \
             {}\nopener administrator declaration\n",
            3,
            "01".repeat(32)
        );
        assert_eq!(String::from_utf8(text), Ok(expected));
    }

    /// The statement of `kind` with `fields`, read as an opening.
    fn read_as_opening(kind: &str, fields: &[(&str, &str)]) -> Result<Opening, Error> {
        let fields = fields
            .iter()
            .map(|(key, value)| Field::new(key, value).expect("a field"))
            .collect();
        Opening::read(&Statement::new(
            Namespace::new(LEDGER, kind).expect("a namespace"),
            fields,
        ))
    }

    /// Verifies: REQ-DRIVE-13. Technique: partition. Oracle: specification.
    #[test]
    fn a_statement_that_is_no_opening_is_refused_typed() {
        // Technique: equivalence partitioning of the namespace, the
        // fields' places and each field's value; oracle: the form this
        // module writes.
        let space = format!("{:032x}", 3);
        let after = format!("7 {}", "01".repeat(32));
        let whole = [
            ("space", space.as_str()),
            ("epoch", "2"),
            ("after", after.as_str()),
            ("opener", "take"),
        ];
        assert!(read_as_opening(KIND, &whole).is_ok());
        assert_eq!(read_as_opening("move", &whole), Err(Error::Namespace));
        let other = Opening::read(&Statement::new(
            Namespace::new("atomos-project", KIND).expect("a namespace"),
            Vec::new(),
        ));
        assert_eq!(other, Err(Error::Namespace));
        assert_eq!(
            read_as_opening(KIND, &whole[..3]),
            Err(Error::Order {
                place: 4,
                expected: "opener"
            })
        );
        let mut longer = whole.to_vec();
        longer.push(("opener", "take"));
        assert_eq!(
            read_as_opening(KIND, &longer),
            Err(Error::Order {
                place: 5,
                expected: "the opening's end"
            })
        );
        for (place, key, value, holds) in [
            (0, "space", "3", "space"),
            (1, "epoch", "4294967296", "epoch"),
            (2, "after", "7", "log's head"),
            (3, "opener", "administrator", "opener"),
        ] {
            let mut fields = whole.to_vec();
            fields[place] = (key, value);
            assert_eq!(
                read_as_opening(KIND, &fields),
                Err(Error::Value { key, holds })
            );
        }
    }
}
