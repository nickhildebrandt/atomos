// SPDX-License-Identifier: Apache-2.0

//! A transaction of `nf_tables`: its changes framed as one batch
//! (`NFNL_MSG_BATCH_BEGIN`, the changes, `NFNL_MSG_BATCH_END`), which the
//! kernel applies whole or not at all, and the kernel's answer to it read
//! as committed or refused at the change that failed.
//!
//! **One batch, one commit.** `nfnetlink_rcv_batch` checks every message
//! of a batch against the next generation of the ruleset and commits them
//! together; where any is refused, it aborts them all. So a table's
//! adoption, its sets' declarations and their elements, sent as one batch,
//! are never seen half done -- by a packet or by a reader. The batch is
//! one datagram: the caller sends it whole in one `sendmsg`, on a socket
//! whose buffers hold it and its answers ([`Room`]).
//!
//! **What each change answers.** Every change asks an acknowledgement
//! (`NLM_F_ACK`); the kernel answers each, in order, once it has checked
//! the whole batch: nought for one it took, an errno for one it refused,
//! the batch then aborted. A commit that fails after every change was
//! taken is refused at the batch's beginning. So the answer is complete
//! where every change is acknowledged ([`Heard::Acknowledged`]) and
//! refused at the first refusal ([`Refused`]); the acknowledgements
//! after a refusal carry the batch's numbers, which no later answer reads.
//!
//! **Bounded messages.** An attribute's length is sixteen bits: a list of
//! elements longer than one attribute holds is written as several
//! messages of the one batch ([`MOST_LIST`]), so a set is filled in one
//! transaction as large as the socket's buffers hold: the system's
//! ceilings (`net.core.wmem_max`, `rmem_max`) for any process, beyond them
//! as much as a process with `CAP_NET_ADMIN` of the machine forces.
//!
//! **An orphan is guarded no more.** While a persistent table has no
//! owner, between its socket's close and its adoption, the kernel refuses
//! no socket its change: any with `CAP_NET_ADMIN` in the namespace may
//! change it or adopt it first. A table declared without an owner is never
//! given one (`EOPNOTSUPP`).
//!
//! **A table owned.** `NFT_TABLE_F_OWNER` binds a table to the socket that
//! declared it (its netlink port): every change of it from another socket
//! -- root's `nft` among them -- is refused with `EPERM`; a reader still
//! reads it. `NFT_TABLE_F_PERSIST` keeps it when that socket closes,
//! orphaned, until a socket declares it owned again and so adopts it
//! (Linux 6.9, `nf_tables_updtable`).

use std::fmt;

use super::rules::{self, Chain, Named, Position, Rule};
use super::sets::{self, Element, Flags, Set};
use super::{
    FLAGS, NAME, NEW_SET, NEW_SET_ELEMENT, NEW_TABLE, OWNED, PERSIST, SUBSYSTEM, TableName,
};
use crate::attributes::{NESTED, Overlong, Writer};
use crate::flags::{ACKNOWLEDGE, CREATE, REQUEST};
use crate::{CONTROL_ERROR, Error, Heard, Requests};

/// `NFNL_MSG_BATCH_BEGIN` and `NFNL_MSG_BATCH_END`.
const BATCH_BEGIN: u16 = 0x10;
const BATCH_END: u16 = 0x11;

/// `NFT_MSG_DELTABLE`, `NFT_MSG_DELCHAIN`, `NFT_MSG_DELRULE`,
/// `NFT_MSG_DELSET` and `NFT_MSG_DELOBJ`.
const DELETE_TABLE: u16 = SUBSYSTEM | 0x02;
const DELETE_CHAIN: u16 = SUBSYSTEM | 0x05;
const DELETE_RULE: u16 = SUBSYSTEM | 0x08;
const DELETE_SET: u16 = SUBSYSTEM | 0x0b;
const DELETE_OBJECT: u16 = SUBSYSTEM | 0x14;

/// Places a rule after another, or at its chain's end (`NLM_F_APPEND`,
/// `linux/netlink.h`): of no family's message but a new rule's, so not
/// among [`crate::flags`].
const APPEND: u16 = 0x800;

/// `NFT_MSG_DELSETELEM` and `NFT_MSG_DESTROYSETELEM`.
const DELETE_SET_ELEMENT: u16 = SUBSYSTEM | 0x0e;
const DESTROY_SET_ELEMENT: u16 = SUBSYSTEM | 0x1e;

/// The most bytes of elements one message's list holds: an attribute's
/// sixteen-bit length, less the list's own header.
pub const MOST_LIST: usize = u16::MAX as usize - 4;

/// Whether a table is bound to the socket that declares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ownership {
    /// Any socket with the privilege changes it.
    Shared,
    /// Only the declaring socket changes it, and it goes when that socket
    /// closes (`NFT_TABLE_F_OWNER`).
    Owned,
    /// Only the declaring socket changes it, and it stays, orphaned, when
    /// that socket closes, for the next to adopt (`NFT_TABLE_F_OWNER`,
    /// `NFT_TABLE_F_PERSIST`).
    OwnedPersistent,
}

impl Ownership {
    /// The table's flags.
    fn flags(self) -> u32 {
        match self {
            Self::Shared => 0,
            Self::Owned => OWNED,
            Self::OwnedPersistent => OWNED | PERSIST,
        }
    }
}

/// What one message of a batch changes, as its refusal names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// A table declared, created or adopted.
    Table(String),
    /// A set declared.
    Set(String),
    /// Elements added to a set.
    Add(String),
    /// Elements taken from a set, those it lacks passed over.
    Remove(String),
    /// Every element taken from a set.
    Flush(String),
    /// A chain declared.
    Chain(String),
    /// A rule placed in a chain, or a set of its own declared or filled
    /// before it.
    Rule(String),
    /// An object declared.
    Object(String),
    /// A table taken away.
    DeleteTable(String),
    /// A chain taken away.
    DeleteChain(String),
    /// A rule of a chain, by its handle, taken away.
    DeleteRule(String, u64),
    /// A set taken away.
    DeleteSet(String),
    /// An object taken away.
    DeleteObject(String),
}

impl fmt::Display for Change {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Table(table) => write!(formatter, "the declaration of table {table:?}"),
            Self::Set(set) => write!(formatter, "the declaration of set {set:?}"),
            Self::Add(set) => write!(formatter, "elements added to set {set:?}"),
            Self::Remove(set) => write!(formatter, "elements taken from set {set:?}"),
            Self::Flush(set) => write!(formatter, "the emptying of set {set:?}"),
            Self::Chain(chain) => write!(formatter, "the declaration of chain {chain:?}"),
            Self::Rule(chain) => write!(formatter, "a rule placed in chain {chain:?}"),
            Self::Object(object) => write!(formatter, "the declaration of object {object:?}"),
            Self::DeleteTable(table) => write!(formatter, "the deletion of table {table:?}"),
            Self::DeleteChain(chain) => write!(formatter, "the deletion of chain {chain:?}"),
            Self::DeleteRule(chain, handle) => {
                write!(
                    formatter,
                    "the deletion of rule {handle} of chain {chain:?}"
                )
            }
            Self::DeleteSet(set) => write!(formatter, "the deletion of set {set:?}"),
            Self::DeleteObject(object) => {
                write!(formatter, "the deletion of object {object:?}")
            }
        }
    }
}

/// Why a change cannot be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unwritable {
    /// A table's or a set's name `nf_tables` does not hold.
    #[error(transparent)]
    Name(#[from] sets::Refusal),
    /// A value longer than an attribute's length can say.
    #[error(transparent)]
    Overlong(#[from] Overlong),
    /// A rule to be placed after the one the transaction placed before,
    /// where it placed none.
    #[error("a rule placed after the rule before it, where the transaction placed none")]
    Unplaced,
}

/// A batch being written on a socket's numbers: its beginning framed,
/// then each change.
#[derive(Debug)]
pub struct Batch<'a> {
    requests: &'a mut Requests,
    bytes: Vec<u8>,
    begin: u32,
    changes: Vec<(u32, Change)>,
    /// How many rules it placed: the last one's number within the
    /// transaction (`NFTA_RULE_ID`), which the next placed after it names
    /// ([`Position::AfterWritten`]).
    rules: u32,
}

impl<'a> Batch<'a> {
    /// A batch begun with the next of `requests`' numbers, each change
    /// numbered by them after it.
    #[must_use]
    pub fn new(requests: &'a mut Requests) -> Self {
        let begin = requests.next();
        let mut bytes = Vec::new();
        frame_control(&mut bytes, BATCH_BEGIN, begin);
        Self {
            requests,
            bytes,
            begin,
            changes: Vec::new(),
            rules: 0,
        }
    }

    /// One change: its header with `sequence`, `nfgenmsg` of `family`,
    /// its attributes.
    fn change(
        &mut self,
        message_type: u16,
        flags: u16,
        family: u8,
        attributes: &[u8],
        change: Change,
    ) {
        let sequence = self.requests.next();
        frame(
            &mut self.bytes,
            message_type,
            REQUEST | ACKNOWLEDGE | flags,
            sequence,
            [family, 0, 0, 0],
            attributes,
        );
        self.changes.push((sequence, change));
    }

    /// `table` declared with `ownership` (`NFT_MSG_NEWTABLE`, created
    /// where it is not there): a table owned by another socket refuses it
    /// (`EPERM`); an orphaned persistent table is adopted by the socket
    /// that sends the batch.
    ///
    /// # Errors
    ///
    /// [`Unwritable`] for a name `nf_tables` does not hold.
    pub fn table(
        &mut self,
        table: &TableName,
        ownership: Ownership,
    ) -> Result<&mut Self, Unwritable> {
        let name = table.checked()?;
        let mut writer = Writer::new();
        writer
            .string(NAME, name)
            .u32_network(FLAGS, ownership.flags());
        let attributes = writer.bytes()?;
        self.change(
            NEW_TABLE,
            CREATE,
            table.family.number(),
            &attributes,
            Change::Table(name.to_owned()),
        );
        Ok(self)
    }

    /// `set` declared in `table` (`NFT_MSG_NEWSET`, created where it is
    /// not there): a set there already, declared the same, keeps its
    /// elements; one declared otherwise refuses the batch (`EEXIST`).
    ///
    /// # Errors
    ///
    /// [`Unwritable`] for a name `nf_tables` does not hold.
    pub fn declare(&mut self, table: &TableName, set: &Set) -> Result<&mut Self, Unwritable> {
        Set::checked_name(&set.name)?;
        let mut writer = Writer::new();
        writer.string(sets::SET_TABLE, table.checked()?);
        // The set's number within the transaction: the batch's count of
        // changes, which no other change of it has.
        set.write(
            &mut writer,
            u32::try_from(self.changes.len()).unwrap_or(u32::MAX),
        );
        let attributes = writer.bytes()?;
        self.change(
            NEW_SET,
            CREATE,
            table.family.number(),
            &attributes,
            Change::Set(set.name.clone()),
        );
        Ok(self)
    }

    /// `elements` added to `set` (`NFT_MSG_NEWSETELEM`), one already
    /// there taken as added; in as many messages as their lists need.
    ///
    /// # Errors
    ///
    /// [`Unwritable`] for a name `nf_tables` does not hold, or an element
    /// longer than a list holds.
    pub fn add(
        &mut self,
        table: &TableName,
        set: &str,
        elements: &[Element],
    ) -> Result<&mut Self, Unwritable> {
        self.elements(
            (NEW_SET_ELEMENT, CREATE),
            table,
            set,
            elements,
            &Change::Add(set.to_owned()),
        )
    }

    /// `elements` taken from `set` (`NFT_MSG_DESTROYSETELEM`, Linux 6.3),
    /// one it lacks passed over rather than refused; in as many messages
    /// as their lists need.
    ///
    /// # Errors
    ///
    /// As [`Batch::add`].
    pub fn remove(
        &mut self,
        table: &TableName,
        set: &str,
        elements: &[Element],
    ) -> Result<&mut Self, Unwritable> {
        self.elements(
            (DESTROY_SET_ELEMENT, 0),
            table,
            set,
            elements,
            &Change::Remove(set.to_owned()),
        )
    }

    /// Every element taken from `set` (`NFT_MSG_DELSETELEM` with no list,
    /// nft's `flush set`).
    ///
    /// # Errors
    ///
    /// [`Unwritable`] for a name `nf_tables` does not hold.
    pub fn flush(&mut self, table: &TableName, set: &str) -> Result<&mut Self, Unwritable> {
        let attributes = list_head(table, set)?.bytes()?;
        self.change(
            DELETE_SET_ELEMENT,
            0,
            table.family.number(),
            &attributes,
            Change::Flush(set.to_owned()),
        );
        Ok(self)
    }

    /// The messages of `elements`: each list as long as an attribute
    /// holds; none for no element. Every message is written before the
    /// first joins the batch, so that one element refused leaves the batch
    /// as it was, never with a part of the elements.
    fn elements(
        &mut self,
        (message_type, flags): (u16, u16),
        table: &TableName,
        set: &str,
        elements: &[Element],
        change: &Change,
    ) -> Result<&mut Self, Unwritable> {
        list_head(table, set)?;
        let messages = lists(elements)?
            .iter()
            .map(|list| {
                let mut writer = list_head(table, set)?;
                writer.put(sets::LIST_ELEMENTS | NESTED, list);
                Ok(writer.bytes()?)
            })
            .collect::<Result<Vec<_>, Unwritable>>();
        for attributes in messages? {
            self.change(
                message_type,
                flags,
                table.family.number(),
                &attributes,
                change.clone(),
            );
        }
        Ok(self)
    }

    /// `chain` declared in `table` (`NFT_MSG_NEWCHAIN`, created where it
    /// is not there; a base chain there already takes the policy given).
    ///
    /// # Errors
    ///
    /// [`Unwritable`] for a name `nf_tables` does not hold.
    pub fn chain(&mut self, table: &TableName, chain: &Chain) -> Result<&mut Self, Unwritable> {
        rules::checked(&chain.name)?;
        let mut writer = Writer::new();
        writer.string(rules::CHAIN_TABLE, table.checked()?);
        chain.write(&mut writer);
        let attributes = writer.bytes()?;
        self.change(
            rules::NEW_CHAIN,
            CREATE,
            table.family.number(),
            &attributes,
            Change::Chain(chain.name.clone()),
        );
        Ok(self)
    }

    /// `rule` placed in its chain of `table` at `position`
    /// (`NFT_MSG_NEWRULE`), each set of its own declared and filled before
    /// it in the same transaction: anonymous and constant, named `__set%d`
    /// (a map `__map%d`) and numbered within the transaction
    /// (`NFTA_SET_ID`), which its lookup names it by.
    ///
    /// # Errors
    ///
    /// [`Unwritable`] for a name `nf_tables` does not hold, a set of its
    /// own whose elements its key cannot hold, or an attribute longer than
    /// its length can say.
    pub fn rule(
        &mut self,
        table: &TableName,
        rule: &Rule,
        position: Position,
    ) -> Result<&mut Self, Unwritable> {
        let table_name = table.checked()?;
        rules::checked(&rule.chain)?;
        let change = Change::Rule(rule.chain.clone());
        // Every message is written before the first joins the batch, so
        // that a refusal leaves the batch as it was.
        let mut messages = Vec::new();
        let mut ids = Vec::new();
        let first = self.changes.len();
        for set in rule.anonymous() {
            let id = u32::try_from(first + messages.len()).unwrap_or(u32::MAX);
            let declared = Set {
                name: set.name().to_owned(),
                key: set.key.clone(),
                flags: Flags {
                    constant: true,
                    interval: set.interval,
                    ..Flags::default()
                },
                timeout: None,
                size: None,
                gc_interval: None,
            };
            let mut writer = Writer::new();
            writer.string(sets::SET_TABLE, table_name);
            declared.write_as(&mut writer, id, sets::ANONYMOUS_SET, set.data);
            messages.push((NEW_SET, CREATE, writer.bytes()?));
            for list in lists(&set.elements)? {
                let mut writer = list_head(table, set.name())?;
                writer
                    .u32_network(sets::LIST_SET_ID, id)
                    .put(sets::LIST_ELEMENTS | NESTED, &list);
                messages.push((NEW_SET_ELEMENT, CREATE, writer.bytes()?));
            }
            ids.push(id);
        }
        let number = self.rules.saturating_add(1);
        let mut writer = Writer::new();
        writer
            .string(rules::RULE_TABLE, table_name)
            .string(rules::RULE_CHAIN, &rule.chain);
        rule.write_expressions(&mut writer, &ids);
        writer.u32_network(rules::RULE_ID, number);
        let flags = match position {
            Position::First => CREATE,
            Position::Last => CREATE | APPEND,
            Position::After(handle) => {
                writer.put(rules::RULE_POSITION, &handle.to_be_bytes());
                CREATE | APPEND
            }
            Position::AfterWritten => {
                if self.rules == 0 {
                    return Err(Unwritable::Unplaced);
                }
                writer.u32_network(rules::RULE_POSITION_ID, self.rules);
                CREATE | APPEND
            }
        };
        messages.push((rules::NEW_RULE, flags, writer.bytes()?));
        for (message_type, flags, attributes) in messages {
            self.change(
                message_type,
                flags,
                table.family.number(),
                &attributes,
                change.clone(),
            );
        }
        self.rules = number;
        Ok(self)
    }

    /// `object` declared in `table` (`NFT_MSG_NEWOBJ`, created where it is
    /// not there).
    ///
    /// # Errors
    ///
    /// [`Unwritable`] for a name `nf_tables` does not hold.
    pub fn object(&mut self, table: &TableName, object: &Named) -> Result<&mut Self, Unwritable> {
        let mut writer = Writer::new();
        writer
            .string(rules::OBJECT_TABLE, table.checked()?)
            .string(rules::OBJECT_NAME, rules::checked(&object.name)?)
            .u32_network(rules::OBJECT_TYPE, object.object.kind().number());
        object.object.write(&mut writer);
        let attributes = writer.bytes()?;
        self.change(
            rules::NEW_OBJECT,
            CREATE,
            table.family.number(),
            &attributes,
            Change::Object(object.name.clone()),
        );
        Ok(self)
    }

    /// `table` taken away, with everything in it (`NFT_MSG_DELTABLE`): one
    /// another socket owns refuses the batch (`EPERM`), one not there
    /// (`ENOENT`).
    ///
    /// # Errors
    ///
    /// [`Unwritable`] for a name `nf_tables` does not hold.
    pub fn delete_table(&mut self, table: &TableName) -> Result<&mut Self, Unwritable> {
        let mut writer = Writer::new();
        writer.string(NAME, table.checked()?);
        let attributes = writer.bytes()?;
        self.change(
            DELETE_TABLE,
            0,
            table.family.number(),
            &attributes,
            Change::DeleteTable(table.name.clone()),
        );
        Ok(self)
    }

    /// `chain` of `table` taken away (`NFT_MSG_DELCHAIN`): one that still
    /// holds a rule, or that a rule jumps to, refuses the batch (`EBUSY`).
    ///
    /// # Errors
    ///
    /// [`Unwritable`] for a name `nf_tables` does not hold.
    pub fn delete_chain(
        &mut self,
        table: &TableName,
        chain: &str,
    ) -> Result<&mut Self, Unwritable> {
        let mut writer = Writer::new();
        writer
            .string(rules::CHAIN_TABLE, table.checked()?)
            .string(rules::CHAIN_NAME, rules::checked(chain)?);
        let attributes = writer.bytes()?;
        self.change(
            DELETE_CHAIN,
            0,
            table.family.number(),
            &attributes,
            Change::DeleteChain(chain.to_owned()),
        );
        Ok(self)
    }

    /// The rule of `handle` in `chain` of `table` taken away
    /// (`NFT_MSG_DELRULE`), with the sets of its own.
    ///
    /// # Errors
    ///
    /// [`Unwritable`] for a name `nf_tables` does not hold.
    pub fn delete_rule(
        &mut self,
        table: &TableName,
        chain: &str,
        handle: u64,
    ) -> Result<&mut Self, Unwritable> {
        let mut writer = Writer::new();
        writer
            .string(rules::RULE_TABLE, table.checked()?)
            .string(rules::RULE_CHAIN, rules::checked(chain)?)
            .put(rules::RULE_HANDLE, &handle.to_be_bytes());
        let attributes = writer.bytes()?;
        self.change(
            DELETE_RULE,
            0,
            table.family.number(),
            &attributes,
            Change::DeleteRule(chain.to_owned(), handle),
        );
        Ok(self)
    }

    /// `set` of `table` taken away (`NFT_MSG_DELSET`): one a rule still
    /// refers to refuses the batch (`EBUSY`).
    ///
    /// # Errors
    ///
    /// [`Unwritable`] for a name `nf_tables` does not hold.
    pub fn delete_set(&mut self, table: &TableName, set: &str) -> Result<&mut Self, Unwritable> {
        let mut writer = Writer::new();
        writer
            .string(sets::SET_TABLE, table.checked()?)
            .string(sets::SET_NAME, Set::checked_name(set)?);
        let attributes = writer.bytes()?;
        self.change(
            DELETE_SET,
            0,
            table.family.number(),
            &attributes,
            Change::DeleteSet(set.to_owned()),
        );
        Ok(self)
    }

    /// The object `name` of `kind` in `table` taken away
    /// (`NFT_MSG_DELOBJ`): `kind` the kernel's number of its kind, which
    /// the kernel names an object by beside its name -- an
    /// [`ObjectKind`](super::expressions::ObjectKind)'s, or a foreign
    /// object's as its dump said it ([`rules::ReadObject::Foreign`]), so
    /// that an object atomos does not write is taken away too; one a rule
    /// still applies refuses the batch (`EBUSY`).
    ///
    /// # Errors
    ///
    /// [`Unwritable`] for a name `nf_tables` does not hold.
    pub fn delete_object(
        &mut self,
        table: &TableName,
        kind: u32,
        name: &str,
    ) -> Result<&mut Self, Unwritable> {
        let mut writer = Writer::new();
        writer
            .string(rules::OBJECT_TABLE, table.checked()?)
            .string(rules::OBJECT_NAME, rules::checked(name)?)
            .u32_network(rules::OBJECT_TYPE, kind);
        let attributes = writer.bytes()?;
        self.change(
            DELETE_OBJECT,
            0,
            table.family.number(),
            &attributes,
            Change::DeleteObject(name.to_owned()),
        );
        Ok(self)
    }

    /// The batch ended: its end framed with the next number.
    #[must_use]
    pub fn ended(mut self) -> Transaction {
        frame_control(&mut self.bytes, BATCH_END, self.requests.next());
        Transaction {
            bytes: std::mem::take(&mut self.bytes),
            begin: self.begin,
            changes: std::mem::take(&mut self.changes),
        }
    }
}

/// The lists `elements` are written in: each as long as an attribute
/// holds; none for no element.
fn lists(elements: &[Element]) -> Result<Vec<Vec<u8>>, Unwritable> {
    let mut lists = Vec::new();
    let mut list = Vec::new();
    for element in elements {
        let mut writer = Writer::new();
        writer.nest(1, |inner| element.write(inner));
        let written = writer.bytes()?;
        if written.len() > MOST_LIST {
            return Err(Overlong.into());
        }
        if list.len() + written.len() > MOST_LIST {
            lists.push(std::mem::take(&mut list));
        }
        list.extend_from_slice(&written);
    }
    if !list.is_empty() {
        lists.push(list);
    }
    Ok(lists)
}

/// A table's and a set's names, as a list of elements begins.
fn list_head(table: &TableName, set: &str) -> Result<Writer, Unwritable> {
    let mut writer = Writer::new();
    writer
        .string(sets::LIST_TABLE, table.checked()?)
        .string(sets::LIST_SET, Set::checked_name(set)?);
    Ok(writer)
}

/// A message appended to `bytes`, as the one framing lays it out
/// ([`crate::frame`]): its header -- its length, type, flags, sequence and
/// no port --, then `generic` and `attributes`, padded to four bytes.
fn frame(
    bytes: &mut Vec<u8>,
    message_type: u16,
    flags: u16,
    sequence: u32,
    generic: [u8; 4],
    attributes: &[u8],
) {
    let payload = [&generic[..], attributes].concat();
    bytes.extend_from_slice(&crate::frame(message_type, flags, sequence, &payload));
}

/// A batch's beginning or end: `nfgenmsg` naming `nf_tables` as the
/// subsystem the batch is for (`res_id`, in network byte order).
fn frame_control(bytes: &mut Vec<u8>, message_type: u16, sequence: u32) {
    let subsystem = (SUBSYSTEM >> 8).to_be_bytes();
    frame(
        bytes,
        message_type,
        REQUEST,
        sequence,
        [0, 0, subsystem[0], subsystem[1]],
        &[],
    );
}

/// The room a socket's send buffer keeps beyond the datagram it sends:
/// `netlink_sendmsg` refuses one longer than the buffer less 32 bytes
/// (`EMSGSIZE`).
const SEND_SLACK: usize = 32;

/// The most a socket's receive queue is charged for one change's
/// acknowledgement, the kernel's buffer of it (its `truesize`: a small
/// head and the `sk_buff`), with room to spare.
pub const ANSWER_ROOM: usize = 1024;

/// The most a socket's receive queue is charged for the one refusal that
/// explains itself (`NLMSGERR_ATTR_MSG`, `_OFFS`), beyond an
/// acknowledgement's room.
const REFUSAL_ROOM: usize = 4096;

/// The room a transaction needs of its socket's buffers, as the kernel
/// keeps them (twice what is asked, `SO_SNDBUF`, `SO_RCVBUF`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    /// Of the send buffer: the datagram and the kernel's slack.
    pub send: usize,
    /// Of the receive queue: each change's acknowledgement, the
    /// beginning's, and one refusal explained.
    pub receive: usize,
}

/// A batch ended: what is sent, in one datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    bytes: Vec<u8>,
    begin: u32,
    changes: Vec<(u32, Change)>,
}

impl Transaction {
    /// The bytes to send, whole, in one `sendmsg`.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// How many changes it holds: its messages but its beginning and end.
    #[must_use]
    pub fn changes(&self) -> usize {
        self.changes.len()
    }

    /// The room it needs of its socket's buffers, the kernel's keeping.
    #[must_use]
    pub fn room(&self) -> Room {
        Room {
            send: self.bytes.len() + SEND_SLACK,
            receive: (self.changes.len() + 1) * ANSWER_ROOM + REFUSAL_ROOM,
        }
    }

    /// Its answer, nothing of it read yet.
    #[must_use]
    pub fn answer(&self) -> Commit {
        Commit {
            begin: self.begin,
            changes: self.changes.clone(),
            acknowledged: vec![false; self.changes.len()],
            waiting: self.changes.len(),
        }
    }
}

/// Why a transaction was not committed.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// The kernel refused the batch as a whole -- its privilege, its
    /// commit -- or its answer could not be read.
    #[error("nf_tables refused the transaction as a whole")]
    Whole(#[source] Error),
    /// The kernel refused one change, and so the whole.
    #[error("nf_tables refused the transaction at its change {index}, {change}")]
    At {
        /// Where the change stands in the batch, from nought.
        index: usize,
        /// What it changes.
        change: Change,
        /// The kernel's refusal.
        #[source]
        error: Error,
    },
}

impl Refused {
    /// The kernel's refusal.
    #[must_use]
    pub fn error(&self) -> &Error {
        match self {
            Self::Whole(error) | Self::At { error, .. } => error,
        }
    }
}

/// The kernel's answer to one transaction, read datagram by datagram.
#[derive(Debug, Clone)]
pub struct Commit {
    begin: u32,
    changes: Vec<(u32, Change)>,
    acknowledged: Vec<bool>,
    waiting: usize,
}

impl Commit {
    /// Reads what one datagram says of the answer: messages of numbers
    /// not the batch's passed over unread; each change's acknowledgement
    /// counted, once.
    ///
    /// # Errors
    ///
    /// [`Refused::At`] for the kernel's refusal of a change;
    /// [`Refused::Whole`] for its refusal of the batch's beginning -- its
    /// privilege, its commit --, and for bytes that are no netlink message
    /// or a message of the batch's numbers that is no acknowledgement.
    pub fn read(&mut self, datagram: &[u8]) -> Result<Heard, Refused> {
        for framed in crate::messages(datagram) {
            let crate::Framed {
                message_type,
                flags,
                sequence,
                payload,
            } = framed.map_err(Refused::Whole)?;
            let change = self
                .changes
                .iter()
                .position(|(number, _)| *number == sequence);
            if change.is_none() && sequence != self.begin {
                continue;
            }
            let code = (message_type == CONTROL_ERROR)
                .then(|| payload.first_chunk::<4>().copied())
                .flatten()
                .map(i32::from_ne_bytes)
                .ok_or(Refused::Whole(Error::Undecodable))?;
            match (change, code) {
                (Some(index), 0) => {
                    if !self.acknowledged[index] {
                        self.acknowledged[index] = true;
                        self.waiting -= 1;
                    }
                }
                (None, 0) => return Err(Refused::Whole(Error::Undecodable)),
                (change, code) => {
                    let explanation =
                        crate::error_explained(flags, &payload[4..]).map_err(Refused::Whole)?;
                    return Err(match (change, crate::refusal(code, explanation)) {
                        (Some(index), error @ Error::Refused { .. }) => Refused::At {
                            index,
                            change: self.changes[index].1.clone(),
                            error,
                        },
                        (_, error) => Refused::Whole(error),
                    });
                }
            }
        }
        Ok(if self.waiting == 0 {
            Heard::Acknowledged
        } else {
            Heard::Continues
        })
    }
}

#[cfg(test)]
mod tests {

    use proptest::prelude::{any, proptest};

    use super::{APPEND, Batch, Change, MOST_LIST, Ownership, Refused, Transaction, Unwritable};
    use crate::attributes;
    use crate::flags::{ACKNOWLEDGE, CREATE, REQUEST};
    use crate::nftables::expressions::{Anonymous, Expression, ObjectKind, Register, SetReference};
    use crate::nftables::rules::{Chain, Named, Object, Position, Rule};
    use crate::nftables::sets::{Element, Field, Flags, Key, Refusal, Set};
    use crate::nftables::{TableFamily, TableName};
    use crate::{Error, Heard, Requests};

    fn atomos() -> TableName {
        TableName {
            family: TableFamily::Inet,
            name: "atomos".to_owned(),
        }
    }

    /// The messages of `bytes`: each one's type, flags, sequence and
    /// payload.
    fn messages(bytes: &[u8]) -> Vec<(u16, u16, u32, Vec<u8>)> {
        let mut rest = bytes;
        let mut read = Vec::new();
        while !rest.is_empty() {
            let length = u32::from_ne_bytes(rest[..4].try_into().expect("four bytes")) as usize;
            read.push((
                u16::from_ne_bytes([rest[4], rest[5]]),
                u16::from_ne_bytes([rest[6], rest[7]]),
                u32::from_ne_bytes(rest[8..12].try_into().expect("four bytes")),
                rest[16..length].to_vec(),
            ));
            rest = &rest[length.next_multiple_of(4)..];
        }
        read
    }

    /// The kernel's answer to the message numbered `sequence`: an error
    /// message carrying `code`, the request's header echoed after it.
    fn answer(sequence: u32, code: i32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&36_u32.to_ne_bytes());
        bytes.extend_from_slice(&2_u16.to_ne_bytes());
        bytes.extend_from_slice(&0x100_u16.to_ne_bytes());
        bytes.extend_from_slice(&sequence.to_ne_bytes());
        bytes.extend_from_slice(&0_u32.to_ne_bytes());
        bytes.extend_from_slice(&code.to_ne_bytes());
        bytes.extend_from_slice(&[0; 16]);
        bytes
    }

    fn ipv4_elements(count: u32) -> Vec<Element> {
        (0..count)
            .map(|number| Element {
                key: number.to_be_bytes().to_vec(),
                ends: false,
                timeout: None,
                data: None,
            })
            .collect()
    }

    fn transaction(elements: &[Element]) -> Transaction {
        let mut requests = Requests::default();
        let mut batch = Batch::new(&mut requests);
        batch
            .table(&atomos(), Ownership::OwnedPersistent)
            .expect("a table")
            .declare(
                &atomos(),
                &Set {
                    name: "listed".to_owned(),
                    key: Key::of(Field::Ipv4),
                    flags: Flags::default(),
                    timeout: None,
                    size: None,
                    gc_interval: None,
                },
            )
            .expect("a set")
            .add(&atomos(), "listed", elements)
            .expect("elements");
        batch.ended()
    }

    /// Verifies: REQ-NETLINK-44. Technique: partition. Oracle: specification.
    /// A batch is its beginning and end, each `nfgenmsg` naming
    /// `nf_tables` (`res_id` 10 in network byte order) with no
    /// acknowledgement asked, and between them each change numbered in
    /// turn, asking its acknowledgement: the table owned and persistent,
    /// declared or created.
    #[test]
    fn a_batch_frames_its_changes_between_its_beginning_and_end() {
        let transaction = transaction(&ipv4_elements(2));
        let read = messages(transaction.bytes());
        let types = read.iter().map(|message| message.0).collect::<Vec<_>>();
        assert_eq!(types, [0x10, 0x0a00, 0x0a09, 0x0a0c, 0x11]);
        let sequences = read.iter().map(|message| message.2).collect::<Vec<_>>();
        assert_eq!(sequences, [1, 2, 3, 4, 5]);
        for control in [&read[0], &read[4]] {
            assert_eq!(control.1, REQUEST);
            assert_eq!(control.3, [0, 0, 0, 10]);
        }
        for change in &read[1..4] {
            assert_eq!(change.1, REQUEST | ACKNOWLEDGE | CREATE);
            assert_eq!(&change.3[..4], [1, 0, 0, 0]);
        }
        let table = attributes::by_kind(&read[1].3[4..]).expect("attributes");
        assert_eq!(attributes::string_of(table[&1]), Ok("atomos".to_owned()));
        assert_eq!(attributes::u32_network(table[&2]), Ok(0x2 | 0x4));
        assert_eq!(transaction.changes(), 3);
        assert_eq!(
            libc::NFNL_MSG_BATCH_BEGIN,
            0x10,
            "the kernel's number for a batch's beginning"
        );
        assert_eq!(libc::NFNL_MSG_BATCH_END, 0x11);
        assert_eq!(libc::NFT_MSG_DELSETELEM, 14);
    }

    /// Verifies: REQ-NETLINK-44. Technique: partition. Oracle: specification.
    /// A table's ownership as its flags: none, owned, owned and
    /// persistent (`NFT_TABLE_F_OWNER`, `NFT_TABLE_F_PERSIST`).
    #[test]
    fn a_table_s_ownership_is_said_by_its_flags() {
        for (ownership, flags) in [
            (Ownership::Shared, 0),
            (Ownership::Owned, 0x2),
            (Ownership::OwnedPersistent, 0x6),
        ] {
            let mut requests = Requests::default();
            let mut batch = Batch::new(&mut requests);
            batch.table(&atomos(), ownership).expect("a table");
            let read = messages(batch.ended().bytes());
            let table = attributes::by_kind(&read[1].3[4..]).expect("attributes");
            assert_eq!(attributes::u32_network(table[&2]), Ok(flags));
        }
    }

    /// Verifies: REQ-NETLINK-45. Technique: boundary. Oracle: specification.
    /// Elements are written in as many messages as an attribute's length
    /// needs, each list within it, every element once and in order; none
    /// for no element.
    #[test]
    fn elements_beyond_one_list_are_written_in_several_messages_of_one_batch() {
        // An IPv4 element is 16 bytes in its list: its nest, its key's
        // nest, the value's attribute and the value.
        let per = 16;
        let fits = u32::try_from(MOST_LIST / per).expect("a count");
        for (count, lists) in [(0, 0), (1, 1), (fits, 1), (fits + 1, 2), (3 * fits, 3)] {
            let transaction = transaction(&ipv4_elements(count));
            let read = messages(transaction.bytes());
            let elements = read
                .iter()
                .filter(|message| message.0 == 0x0a0c)
                .map(|message| {
                    let said = attributes::by_kind(&message.3[4..]).expect("attributes");
                    assert_eq!(attributes::string_of(said[&2]), Ok("listed".to_owned()));
                    let list = said[&3];
                    assert!(list.len() <= MOST_LIST);
                    attributes::read(list).expect("a list").len()
                })
                .collect::<Vec<_>>();
            assert_eq!(elements.len(), lists, "{count} elements");
            assert_eq!(elements.iter().sum::<usize>(), count as usize);
        }
    }

    /// Verifies: REQ-NETLINK-45. Technique: partition. Oracle: specification.
    /// Elements taken away are destroyed (`NFT_MSG_DESTROYSETELEM`), a set
    /// emptied by a deletion with no list; names `nf_tables` does not hold,
    /// and an element no list holds, are refused before anything is sent.
    #[test]
    fn removals_and_flushes_are_framed_and_bad_names_refused() {
        let mut requests = Requests::default();
        let mut batch = Batch::new(&mut requests);
        batch
            .remove(&atomos(), "listed", &ipv4_elements(1))
            .expect("removed")
            .flush(&atomos(), "listed")
            .expect("flushed");
        let read = messages(batch.ended().bytes());
        assert_eq!(read[1].0, 0x0a1e);
        assert_eq!(read[1].1, REQUEST | ACKNOWLEDGE);
        assert_eq!(read[2].0, 0x0a0e);
        let flushed = attributes::by_kind(&read[2].3[4..]).expect("attributes");
        assert!(!flushed.contains_key(&3));
        let mut batch = Batch::new(&mut requests);
        let nameless = TableName {
            family: TableFamily::Inet,
            name: String::new(),
        };
        assert_eq!(
            batch.table(&nameless, Ownership::Owned).map(|_| ()),
            Err(Unwritable::Name(Refusal::Name))
        );
        assert_eq!(
            batch.flush(&atomos(), &"s".repeat(256)).map(|_| ()),
            Err(Unwritable::Name(Refusal::Name))
        );
        let huge = Element {
            key: vec![0; 70_000],
            ends: false,
            timeout: None,
            data: None,
        };
        assert!(matches!(
            batch.add(&atomos(), "listed", &[huge]),
            Err(Unwritable::Overlong(_))
        ));
        // Its list's nest 65,532 bytes: one more than a list holds.
        let long = Element {
            key: vec![0; 65_520],
            ends: false,
            timeout: None,
            data: None,
        };
        assert!(matches!(
            batch.add(&atomos(), "listed", std::slice::from_ref(&long)),
            Err(Unwritable::Overlong(_))
        ));
        // A list's worth of elements before the one refused leaves no
        // message behind: the batch is ended as it was begun.
        let mut many = ipv4_elements(5_000);
        many.push(long);
        assert!(matches!(
            batch.add(&atomos(), "listed", &many),
            Err(Unwritable::Overlong(_))
        ));
        let transaction = batch.ended();
        assert_eq!(transaction.changes(), 0);
        assert_eq!(messages(transaction.bytes()).len(), 2);
        for change in [
            Change::Table("t".to_owned()),
            Change::Set("s".to_owned()),
            Change::Add("s".to_owned()),
            Change::Remove("s".to_owned()),
            Change::Flush("s".to_owned()),
        ] {
            assert!(change.to_string().contains('"'));
        }
    }

    fn own_set_rule() -> Rule {
        Rule {
            chain: "input".to_owned(),
            expressions: vec![
                Expression::Lookup {
                    source: Register::of(1).expect("a register"),
                    set: SetReference::Anonymous(Anonymous {
                        key: Key::of(Field::Port),
                        interval: false,
                        data: None,
                        elements: vec![Element {
                            key: 22_u16.to_be_bytes().to_vec(),
                            ends: false,
                            timeout: None,
                            data: None,
                        }],
                    }),
                    destination: None,
                    inverted: false,
                },
                Expression::Counter,
            ],
        }
    }

    /// Verifies: REQ-NETLINK-48. Technique: partition, each position and
    /// a rule with a set of its own. Oracle: specification, nft's batch as
    /// strace read it.
    /// A rule's own set is declared anonymous and constant and filled by
    /// its number in the transaction before the rule, which names it by
    /// that number; each rule is numbered in turn, placed last, first,
    /// after a handle or after the rule placed before it; a rule after
    /// none placed before is refused, leaving the batch as it was.
    #[test]
    fn a_rule_s_own_set_goes_before_it_and_each_position_is_said() {
        let mut requests = Requests::default();
        let mut batch = Batch::new(&mut requests);
        assert_eq!(
            batch
                .rule(&atomos(), &own_set_rule(), Position::AfterWritten)
                .map(|_| ()),
            Err(Unwritable::Unplaced)
        );
        batch
            .rule(&atomos(), &own_set_rule(), Position::Last)
            .expect("a rule");
        for position in [Position::First, Position::After(41), Position::AfterWritten] {
            batch
                .rule(
                    &atomos(),
                    &Rule {
                        chain: "input".to_owned(),
                        expressions: vec![Expression::Counter],
                    },
                    position,
                )
                .expect("a rule");
        }
        let read = messages(batch.ended().bytes());
        let types = read.iter().map(|message| message.0).collect::<Vec<_>>();
        assert_eq!(
            types,
            [0x10, 0x0a09, 0x0a0c, 0x0a06, 0x0a06, 0x0a06, 0x0a06, 0x11]
        );
        let set = attributes::by_kind(&read[1].3[4..]).expect("attributes");
        assert_eq!(attributes::string_of(set[&2]), Ok("__set%d".to_owned()));
        // NFT_SET_ANONYMOUS | NFT_SET_CONSTANT, numbered 0: the batch's
        // count of changes before it.
        assert_eq!(attributes::u32_network(set[&3]), Ok(0x3));
        assert_eq!(attributes::u32_network(set[&10]), Ok(0));
        let elements = attributes::by_kind(&read[2].3[4..]).expect("attributes");
        assert_eq!(attributes::u32_network(elements[&4]), Ok(0));
        assert_eq!(
            attributes::string_of(elements[&2]),
            Ok("__set%d".to_owned())
        );
        let said = |index: usize| attributes::by_kind(&read[index].3[4..]).expect("attributes");
        let first = said(3);
        assert_eq!(attributes::u32_network(first[&9]), Ok(1));
        assert!(!first.contains_key(&6) && !first.contains_key(&10));
        assert_eq!(
            Expression::read(attributes::read(first[&4]).expect("a list")[0].value),
            Ok(Expression::Lookup {
                source: Register::of(1).expect("a register"),
                set: SetReference::Named("__set%d".to_owned()),
                destination: None,
                inverted: false,
            })
        );
        let append = REQUEST | ACKNOWLEDGE | CREATE | APPEND;
        assert_eq!(read[3].1, append);
        assert_eq!(read[4].1, REQUEST | ACKNOWLEDGE | CREATE);
        assert_eq!(attributes::u32_network(said(4)[&9]), Ok(2));
        assert_eq!(read[5].1, append);
        assert_eq!(attributes::u64_network(said(5)[&6]), Ok(41));
        assert_eq!(read[6].1, append);
        assert_eq!(attributes::u32_network(said(6)[&10]), Ok(3));
        assert_eq!(attributes::u32_network(said(6)[&9]), Ok(4));
    }

    /// Verifies: REQ-NETLINK-48. Technique: partition, each change.
    /// Oracle: specification, `linux/netfilter/nf_tables.h`.
    /// Chains and objects are declared, and tables, chains, rules by
    /// handle, sets and objects taken away, each its own message of its
    /// type naming what it changes; bad names are refused before anything
    /// is sent.
    #[test]
    fn chains_objects_and_deletions_are_framed_and_named() {
        let mut requests = Requests::default();
        let mut batch = Batch::new(&mut requests);
        batch
            .chain(
                &atomos(),
                &Chain {
                    name: "input".to_owned(),
                    base: None,
                },
            )
            .expect("a chain")
            .object(
                &atomos(),
                &Named {
                    name: "counted".to_owned(),
                    object: Object::Counter,
                },
            )
            .expect("an object")
            .delete_rule(&atomos(), "input", 7)
            .expect("a rule")
            .delete_set(&atomos(), "listed")
            .expect("a set")
            .delete_object(&atomos(), ObjectKind::Counter.number(), "counted")
            .expect("an object")
            .delete_chain(&atomos(), "input")
            .expect("a chain")
            .delete_table(&atomos())
            .expect("a table");
        let transaction = batch.ended();
        let read = messages(transaction.bytes());
        let types = read.iter().map(|message| message.0).collect::<Vec<_>>();
        assert_eq!(
            types,
            [
                0x10, 0x0a03, 0x0a12, 0x0a08, 0x0a0b, 0x0a14, 0x0a05, 0x0a02, 0x11
            ]
        );
        let deleted = attributes::by_kind(&read[3].3[4..]).expect("attributes");
        assert_eq!(attributes::u64_network(deleted[&3]), Ok(7));
        let object = attributes::by_kind(&read[5].3[4..]).expect("attributes");
        assert_eq!(attributes::u32_network(object[&3]), Ok(1));
        assert_eq!(transaction.changes(), 7);
        let mut batch = Batch::new(&mut requests);
        let long = "c".repeat(256);
        assert_eq!(
            batch
                .chain(
                    &atomos(),
                    &Chain {
                        name: long.clone(),
                        base: None,
                    }
                )
                .map(|_| ()),
            Err(Unwritable::Name(Refusal::Name))
        );
        assert_eq!(
            batch.delete_rule(&atomos(), &long, 1).map(|_| ()),
            Err(Unwritable::Name(Refusal::Name))
        );
        assert_eq!(
            batch
                .delete_object(&atomos(), ObjectKind::Limit.number(), "")
                .map(|_| ()),
            Err(Unwritable::Name(Refusal::Name))
        );
        assert_eq!(batch.ended().changes(), 0);
    }

    /// Verifies: REQ-NETLINK-48. Technique: partition, each change.
    /// Oracle: specification.
    /// Each change of a chain, a rule or an object is named as a refusal
    /// names it.
    #[test]
    fn each_change_is_named() {
        for (change, said) in [
            (
                Change::Chain("c".to_owned()),
                "the declaration of chain \"c\"",
            ),
            (Change::Rule("c".to_owned()), "a rule placed in chain \"c\""),
            (
                Change::Object("o".to_owned()),
                "the declaration of object \"o\"",
            ),
            (
                Change::DeleteTable("t".to_owned()),
                "the deletion of table \"t\"",
            ),
            (
                Change::DeleteChain("c".to_owned()),
                "the deletion of chain \"c\"",
            ),
            (
                Change::DeleteRule("c".to_owned(), 7),
                "the deletion of rule 7 of chain \"c\"",
            ),
            (
                Change::DeleteSet("s".to_owned()),
                "the deletion of set \"s\"",
            ),
            (
                Change::DeleteObject("o".to_owned()),
                "the deletion of object \"o\"",
            ),
        ] {
            assert_eq!(change.to_string(), said);
        }
    }

    /// Verifies: REQ-NETLINK-46. Technique: state-transition. Oracle: specification.
    /// The answer is complete when every change is acknowledged, in any
    /// datagrams, an acknowledgement said twice counted once; messages of
    /// other numbers are passed over.
    #[test]
    fn a_transaction_is_committed_when_every_change_is_acknowledged() {
        let transaction = transaction(&ipv4_elements(1));
        let mut commit = transaction.answer();
        assert_eq!(
            commit
                .read(&[answer(2, 0), answer(2, 0)].concat())
                .expect("read"),
            Heard::Continues
        );
        assert_eq!(
            commit
                .read(&[answer(99, -1), answer(3, 0)].concat())
                .expect("read"),
            Heard::Continues
        );
        assert_eq!(
            commit.read(&answer(4, 0)).expect("read"),
            Heard::Acknowledged
        );
    }

    /// Verifies: REQ-NETLINK-46. Technique: partition. Oracle:
    /// specification, `netlink_sendmsg` and the acknowledgements' buffers.
    /// A transaction's room is its datagram and the kernel's slack to send,
    /// and an acknowledgement's room for each change and the beginning and
    /// one refusal explained to answer; it grows with its changes.
    #[test]
    fn a_transaction_needs_the_room_of_its_datagram_and_its_answers() {
        let one = transaction(&ipv4_elements(1));
        assert_eq!(one.room().send, one.bytes().len() + 32);
        assert_eq!(
            one.room().receive,
            (one.changes() + 1) * super::ANSWER_ROOM + 4096
        );
        let many = transaction(&ipv4_elements(20_000));
        assert!(many.changes() > one.changes());
        assert!(many.room().send > one.room().send && many.room().receive > one.room().receive);
    }

    /// Verifies: REQ-NETLINK-46. Technique: partition. Oracle: specification.
    /// A change refused is named with its place and what it changes; the
    /// batch's beginning refused -- the privilege, the commit -- refuses
    /// the whole; an answer that is no acknowledgement, or an
    /// acknowledgement of the beginning, which asked none, is unreadable.
    #[test]
    fn a_refusal_names_the_change_or_the_whole() {
        let transaction = transaction(&ipv4_elements(1));
        let refused = transaction
            .answer()
            .read(&[answer(2, 0), answer(4, -22)].concat())
            .expect_err("refused");
        assert!(matches!(
            &refused,
            Refused::At { index: 2, change: Change::Add(set), .. } if set == "listed"
        ));
        assert_eq!(refused.error().errno(), Some(22));
        let whole = transaction
            .answer()
            .read(&answer(1, -1))
            .expect_err("refused");
        assert!(matches!(whole, Refused::Whole(Error::Refused { .. })));
        assert_eq!(whole.error().errno(), Some(1));
        let mut not_acknowledgement = answer(3, 0);
        not_acknowledgement[4] = 3;
        for unreadable in [
            vec![1, 2, 3],
            not_acknowledgement,
            answer(1, 0),
            answer(3, 7),
        ] {
            let refused = transaction.answer().read(&unreadable).expect_err("unread");
            assert!(
                matches!(refused, Refused::Whole(Error::Undecodable)),
                "{refused:?}"
            );
        }
    }

    /// Verifies: REQ-NETLINK-46. Technique: partition. Oracle: specification.
    /// The fuzz target's seeds read as the answers they stand for: every
    /// change of a table, a set and an element acknowledged; the third
    /// refused with `EINVAL` and the kernel's words, after the first was
    /// acknowledged.
    #[test]
    fn the_commit_fuzzer_s_seeds_are_read_as_the_answers_they_stand_for() {
        let transaction = transaction(&ipv4_elements(1));
        assert_eq!(
            transaction
                .answer()
                .read(&crate::seed("read_nftables_commit", "committed.bin"))
                .expect("read"),
            Heard::Acknowledged
        );
        let refused = transaction
            .answer()
            .read(&crate::seed("read_nftables_commit", "refused.bin"))
            .expect_err("refused");
        let Refused::At {
            index: 2,
            change: Change::Add(_),
            error: Error::Refused { explanation, .. },
        } = &refused
        else {
            panic!("refused at the elements: {refused:?}");
        };
        assert_eq!(explanation.message.as_deref(), Some("set not there"));
        assert_eq!(refused.error().errno(), Some(22));
        assert!(refused.to_string().contains("change 2"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NETLINK-46. Technique: property. Oracle: invariant.
        /// Property: any bytes are read as part of a transaction's answer
        /// or refused, never a panic.
        #[test]
        fn any_bytes_are_read_as_a_commit_s_answer_or_refused(
            bytes in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let transaction = transaction(&ipv4_elements(1));
            let _ = transaction.answer().read(&bytes);
        }
    }
}
