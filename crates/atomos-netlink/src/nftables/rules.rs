// SPDX-License-Identifier: Apache-2.0

//! A table's chains, rules and stateful objects (`linux/netfilter/nf_tables.h`,
//! `NFTA_CHAIN_*`, `NFTA_RULE_*`, `NFTA_OBJ_*`): declared in a transaction
//! by [`super::batch::Batch`], and read back from the dumps of a table's
//! chains, rules and objects ([`Dump`]), so
//! that the firewall's owner (roadmap M21.57) holds what the kernel holds
//! to what it sent.
//!
//! **A chain** is a base chain where it hangs on a hook -- its type, the
//! hook, its priority and the policy for what reaches its end -- or one
//! only a jump reaches. **A rule** is its chain's name and its expressions
//! ([`super::expressions`]); the kernel gives it a handle, by which it is
//! taken away again and another placed after it. **An object** is a
//! named counter, rate limit or connection timeout policy, which rules
//! apply by name.
//!
//! **A rule's own set** (nft's `{ ... }`) is declared with the rule, in the
//! same transaction, before it: anonymous and constant, named `__set%d`
//! (a map `__map%d`) and numbered within the transaction, which the
//! kernel names and which goes with the rule. A dump names it as the
//! kernel does (`__set` and a number) and its elements are read by that
//! name ([`super::sets::SetElements`]).

use std::collections::BTreeMap;
use std::fmt;

use super::expressions::{self, Expression, Limit, ObjectKind, Said};
use super::{HEADER, TableName, VERSION};
use crate::attributes::{self, Malformed, Writer};
use crate::{Buffer, Payload, Readable};

/// `NFT_MSG_NEWCHAIN`, `NFT_MSG_GETCHAIN`, `NFT_MSG_NEWRULE`,
/// `NFT_MSG_GETRULE`, `NFT_MSG_NEWOBJ` and `NFT_MSG_GETOBJ`.
pub(crate) const NEW_CHAIN: u16 = super::SUBSYSTEM | 0x03;
const GET_CHAIN: u16 = super::SUBSYSTEM | 0x04;
/// `NFT_MSG_NEWRULE`: the batch places a rule by it, and a dump answers
/// with it.
pub(crate) const NEW_RULE: u16 = super::SUBSYSTEM | 0x06;
const GET_RULE: u16 = super::SUBSYSTEM | 0x07;
/// `NFT_MSG_NEWOBJ`: the batch declares an object by it, and a dump
/// answers with it.
pub(crate) const NEW_OBJECT: u16 = super::SUBSYSTEM | 0x12;
const GET_OBJECT: u16 = super::SUBSYSTEM | 0x13;

/// `NFTA_CHAIN_TABLE`, `_HANDLE`, `_NAME`, `_HOOK`, `_POLICY` and `_TYPE`;
/// `NFTA_HOOK_HOOKNUM`, `_PRIORITY` and `_DEV` within the hook.
pub(crate) const CHAIN_TABLE: u16 = 1;
const CHAIN_HANDLE: u16 = 2;
/// `NFTA_CHAIN_NAME`, which the batch names a chain taken away by.
pub(crate) const CHAIN_NAME: u16 = 3;
const CHAIN_HOOK: u16 = 4;
const CHAIN_POLICY: u16 = 5;
const CHAIN_TYPE: u16 = 7;
const HOOK_NUMBER: u16 = 1;
const HOOK_PRIORITY: u16 = 2;
const HOOK_DEVICE: u16 = 3;
const HOOK_DEVICES: u16 = 4;

/// `NFTA_RULE_TABLE`, `_CHAIN`, `_HANDLE`, `_EXPRESSIONS`, `_POSITION`,
/// `_ID` and `_POSITION_ID`.
pub(crate) const RULE_TABLE: u16 = 1;
/// `NFTA_RULE_CHAIN`, the chain the batch places a rule in.
pub(crate) const RULE_CHAIN: u16 = 2;
/// `NFTA_RULE_HANDLE`, which the batch names a rule taken away by.
pub(crate) const RULE_HANDLE: u16 = 3;
const RULE_EXPRESSIONS: u16 = 4;
/// `NFTA_RULE_POSITION`, the handle the batch places a rule after.
pub(crate) const RULE_POSITION: u16 = 6;
/// `NFTA_RULE_ID`, the rule's number within the batch's transaction.
pub(crate) const RULE_ID: u16 = 9;
/// `NFTA_RULE_POSITION_ID`, the number of the rule the batch places one
/// after.
pub(crate) const RULE_POSITION_ID: u16 = 10;

/// `NFTA_OBJ_TABLE`, `_NAME`, `_TYPE` and `_DATA`.
pub(crate) const OBJECT_TABLE: u16 = 1;
/// `NFTA_OBJ_NAME`, which the batch names an object by.
pub(crate) const OBJECT_NAME: u16 = 2;
/// `NFTA_OBJ_TYPE`, the kind the batch names an object by.
pub(crate) const OBJECT_TYPE: u16 = 3;
const OBJECT_DATA: u16 = 4;

/// `NFTA_CT_TIMEOUT_L3PROTO`, `_L4PROTO` and `_DATA`.
const TIMEOUT_FAMILY: u16 = 1;
const TIMEOUT_PROTOCOL: u16 = 2;
const TIMEOUT_DATA: u16 = 3;

/// The longest name of a chain or an object, its NUL not counted
/// (`NFT_NAME_MAXLEN` less one).
const LONGEST_NAME: usize = 255;

/// What kind of base chain it is (`NFTA_CHAIN_TYPE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChainKind {
    /// `filter`.
    Filter,
    /// `nat`: the first packet of a connection, whose translation the
    /// tracker keeps.
    Nat,
    /// `route`: what the machine sends, routed again where a rule changed
    /// it.
    Route,
}

impl ChainKind {
    /// Its word, as the kernel names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Filter => "filter",
            Self::Nat => "nat",
            Self::Route => "route",
        }
    }

    fn of(word: &str) -> Option<Self> {
        [Self::Filter, Self::Nat, Self::Route]
            .into_iter()
            .find(|kind| kind.word() == word)
    }
}

/// A netfilter hook of the `inet` family (`enum nf_inet_hooks`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Hook {
    /// `NF_INET_PRE_ROUTING`.
    Prerouting,
    /// `NF_INET_LOCAL_IN`.
    Input,
    /// `NF_INET_FORWARD`.
    Forward,
    /// `NF_INET_LOCAL_OUT`.
    Output,
    /// `NF_INET_POST_ROUTING`.
    Postrouting,
}

impl Hook {
    /// The kernel's number for it.
    #[must_use]
    pub fn number(self) -> u32 {
        match self {
            Self::Prerouting => 0,
            Self::Input => 1,
            Self::Forward => 2,
            Self::Output => 3,
            Self::Postrouting => 4,
        }
    }

    fn of(number: u32) -> Option<Self> {
        [
            Self::Prerouting,
            Self::Input,
            Self::Forward,
            Self::Output,
            Self::Postrouting,
        ]
        .into_iter()
        .find(|hook| hook.number() == number)
    }
}

/// What a base chain does with what reaches its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Policy {
    /// `NF_ACCEPT`.
    Accept,
    /// `NF_DROP`.
    Drop,
}

/// Where a base chain hangs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Base {
    /// Its type.
    pub kind: ChainKind,
    /// Its hook.
    pub hook: Hook,
    /// Its priority: the lower, the earlier of the hook's chains.
    pub priority: i32,
    /// Its policy.
    pub policy: Policy,
}

/// A chain as it is declared.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Chain {
    /// Its name.
    pub name: String,
    /// Where it hangs, for a base chain; none for one only a jump reaches.
    pub base: Option<Base>,
}

/// `name` where `nf_tables` holds it as a chain's or an object's.
///
/// # Errors
///
/// [`super::sets::Refusal::Name`] for a name empty, longer than 255 bytes
/// or holding a NUL.
pub(crate) fn checked(name: &str) -> Result<&str, super::sets::Refusal> {
    if name.is_empty() || name.len() > LONGEST_NAME || name.contains('\0') {
        return Err(super::sets::Refusal::Name);
    }
    Ok(name)
}

impl Chain {
    /// Its attributes after its table's name, as `NFT_MSG_NEWCHAIN` takes
    /// them.
    pub(crate) fn write(&self, writer: &mut Writer) {
        writer.string(CHAIN_NAME, &self.name);
        if let Some(base) = &self.base {
            writer
                .nest(CHAIN_HOOK, |hook| {
                    hook.u32_network(HOOK_NUMBER, base.hook.number())
                        .u32_network(HOOK_PRIORITY, base.priority.cast_unsigned());
                })
                .u32_network(
                    CHAIN_POLICY,
                    match base.policy {
                        Policy::Accept => 1,
                        Policy::Drop => 0,
                    },
                )
                .string(CHAIN_TYPE, base.kind.word());
        }
    }
}

/// A chain as a dump says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadChain {
    /// A chain atomos writes.
    Chain {
        /// Its table's name.
        table: String,
        /// Its handle.
        handle: u64,
        /// The chain.
        chain: Chain,
    },
    /// One atomos does not write -- on a device's hook, of a type, a hook
    /// or a policy it has no word for --, named.
    Foreign {
        /// Its table's name.
        table: String,
        /// Its name.
        name: String,
    },
}

impl Readable for ReadChain {
    fn read(message_type: u16, payload: &[u8]) -> Result<Self, Malformed> {
        if message_type != NEW_CHAIN {
            return Err(Malformed);
        }
        let said = Said::of(payload.get(HEADER..).ok_or(Malformed)?)?;
        let table = said.string(CHAIN_TABLE)?;
        let name = said.string(CHAIN_NAME)?;
        let handle = said.u64(CHAIN_HANDLE)?;
        let foreign = || Self::Foreign {
            table: table.clone(),
            name: name.clone(),
        };
        let Ok(hook) = said.nested(CHAIN_HOOK) else {
            return Ok(Self::Chain {
                table: table.clone(),
                handle,
                chain: Chain {
                    name: name.clone(),
                    base: None,
                },
            });
        };
        let hook = Said::of(hook)?;
        if hook.has(HOOK_DEVICE) || hook.has(HOOK_DEVICES) {
            return Ok(foreign());
        }
        let number = hook.u32(HOOK_NUMBER)?;
        let priority = hook.u32(HOOK_PRIORITY)?.cast_signed();
        let policy = match said.u32(CHAIN_POLICY)? {
            0 => Some(Policy::Drop),
            1 => Some(Policy::Accept),
            _ => None,
        };
        let kind = ChainKind::of(&said.string(CHAIN_TYPE)?);
        Ok(match (Hook::of(number), policy, kind) {
            (Some(hook), Some(policy), Some(kind)) => Self::Chain {
                table,
                handle,
                chain: Chain {
                    name,
                    base: Some(Base {
                        kind,
                        hook,
                        priority,
                        policy,
                    }),
                },
            },
            _ => foreign(),
        })
    }
}

/// A rule as it is sent: its chain and its expressions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Rule {
    /// Its chain's name.
    pub chain: String,
    /// Its expressions, in order.
    pub expressions: Vec<Expression>,
}

impl Rule {
    /// Its expressions as `NFTA_RULE_EXPRESSIONS`, each set of its own
    /// named by the number `ids` gives it in order.
    pub(crate) fn write_expressions(&self, writer: &mut Writer, ids: &[u32]) {
        let mut ids = ids.iter();
        writer.nest(RULE_EXPRESSIONS, |list| {
            for expression in &self.expressions {
                let id = match expression {
                    Expression::Lookup {
                        set: expressions::SetReference::Anonymous(_),
                        ..
                    } => ids.next().copied(),
                    _ => None,
                };
                expression.write(list, id);
            }
        });
    }

    /// The sets of its own, in the order its expressions look them up.
    #[must_use]
    pub fn anonymous(&self) -> Vec<&expressions::Anonymous> {
        self.expressions
            .iter()
            .filter_map(|expression| match expression {
                Expression::Lookup {
                    set: expressions::SetReference::Anonymous(set),
                    ..
                } => Some(set),
                _ => None,
            })
            .collect()
    }
}

/// A rule as a dump says it: its table, chain and handle, and its
/// expressions, a set of its own named as the kernel names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Its table's name.
    pub table: String,
    /// Its chain's name.
    pub chain: String,
    /// Its handle.
    pub handle: u64,
    /// Its expressions.
    pub expressions: Vec<Expression>,
}

impl Readable for Listed {
    fn read(message_type: u16, payload: &[u8]) -> Result<Self, Malformed> {
        if message_type != NEW_RULE {
            return Err(Malformed);
        }
        let said = Said::of(payload.get(HEADER..).ok_or(Malformed)?)?;
        let expressions = match said.nested(RULE_EXPRESSIONS) {
            Ok(list) => expressions::read_list(list)?,
            Err(_) => Vec::new(),
        };
        Ok(Self {
            table: said.string(RULE_TABLE)?,
            chain: said.string(RULE_CHAIN)?,
            handle: said.u64(RULE_HANDLE)?,
            expressions,
        })
    }
}

impl fmt::Display for Rule {
    /// The rule as `nft --debug=netlink` prints it after its table's
    /// family and name: its chain's name, then an expression a line.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.chain)?;
        for expression in &self.expressions {
            write!(formatter, "\n  [ {expression} ]")?;
        }
        Ok(())
    }
}

/// Where a rule is placed in its chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Position {
    /// At its end (`NLM_F_APPEND`).
    Last,
    /// At its beginning.
    First,
    /// After the rule of this handle (`NLM_F_APPEND`,
    /// `NFTA_RULE_POSITION`).
    After(u64),
    /// After the rule the same transaction placed just before
    /// (`NLM_F_APPEND`, `NFTA_RULE_POSITION_ID`): several placed after one
    /// handle keep their order.
    AfterWritten,
}

/// A connection timeout policy (`NFT_OBJECT_CT_TIMEOUT`): of a network
/// family and a transport protocol, each of the protocol's states'
/// timeouts in seconds by the kernel's number for the state
/// (`CTA_TIMEOUT_TCP_*`, `CTA_TIMEOUT_UDP_*`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Timeouts {
    /// The network family (`NFPROTO_*`).
    pub family: u16,
    /// The transport protocol's number.
    pub protocol: u8,
    /// The timeouts said; the kernel keeps its own for every other state.
    pub policy: BTreeMap<u16, u32>,
}

impl Timeouts {
    /// Whether `read` holds every timeout this says, for the same family
    /// and protocol: the kernel says back every state's, its own beside
    /// those said.
    #[must_use]
    pub fn held_in(&self, read: &Self) -> bool {
        self.family == read.family
            && self.protocol == read.protocol
            && self
                .policy
                .iter()
                .all(|(state, seconds)| read.policy.get(state) == Some(seconds))
    }
}

/// A stateful object of a table.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Object {
    /// A counter; the counts a dump says are passed over.
    Counter,
    /// A rate limit.
    Limit(Limit),
    /// A connection timeout policy.
    Timeouts(Timeouts),
}

impl Object {
    /// Its kind.
    #[must_use]
    pub fn kind(&self) -> ObjectKind {
        match self {
            Self::Counter => ObjectKind::Counter,
            Self::Limit(_) => ObjectKind::Limit,
            Self::Timeouts(_) => ObjectKind::CtTimeout,
        }
    }

    /// Its data's attributes (`NFTA_OBJ_DATA`).
    pub(crate) fn write(&self, writer: &mut Writer) {
        writer.nest(OBJECT_DATA, |data| match self {
            Self::Counter => {}
            Self::Limit(limit) => limit.write(data),
            Self::Timeouts(timeouts) => {
                data.put(TIMEOUT_FAMILY, &timeouts.family.to_be_bytes())
                    .u8(TIMEOUT_PROTOCOL, timeouts.protocol)
                    .nest(TIMEOUT_DATA, |policy| {
                        for (state, seconds) in &timeouts.policy {
                            policy.u32_network(*state, *seconds);
                        }
                    });
            }
        });
    }
}

/// A named object as it is declared, or as a dump says it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Named {
    /// Its name.
    pub name: String,
    /// What it is.
    pub object: Object,
}

/// An object as a dump says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadObject {
    /// One atomos writes.
    Object {
        /// Its table's name.
        table: String,
        /// The object.
        named: Named,
    },
    /// One of a kind, or with data, atomos does not write, named.
    Foreign {
        /// Its table's name.
        table: String,
        /// Its name.
        name: String,
        /// The kernel's number of its kind (`NFT_OBJECT_*`), which a
        /// deletion names it by beside its name.
        kind: u32,
    },
}

impl Readable for ReadObject {
    fn read(message_type: u16, payload: &[u8]) -> Result<Self, Malformed> {
        if message_type != NEW_OBJECT {
            return Err(Malformed);
        }
        let said = Said::of(payload.get(HEADER..).ok_or(Malformed)?)?;
        let table = said.string(OBJECT_TABLE)?;
        let name = said.string(OBJECT_NAME)?;
        let data = Said::of(said.nested(OBJECT_DATA).unwrap_or_default())?;
        let kind = said.u32(OBJECT_TYPE)?;
        let object = match ObjectKind::of(kind) {
            Some(ObjectKind::Counter) => Some(Object::Counter),
            Some(ObjectKind::Limit) => Limit::read(&data)?.map(Object::Limit),
            Some(ObjectKind::CtTimeout) => Some(Object::Timeouts(timeouts(&data)?)),
            None => None,
        };
        Ok(match object {
            Some(object) => Self::Object {
                table,
                named: Named { name, object },
            },
            None => Self::Foreign { table, name, kind },
        })
    }
}

/// A timeout policy's data.
fn timeouts(data: &Said<'_>) -> Result<Timeouts, Malformed> {
    let family = u16::from_be_bytes(
        <[u8; 2]>::try_from(data.nested(TIMEOUT_FAMILY)?).map_err(|_| Malformed)?,
    );
    let protocol = attributes::u8_of(data.nested(TIMEOUT_PROTOCOL)?)?;
    let policy = attributes::read(data.nested(TIMEOUT_DATA)?)?
        .into_iter()
        .map(|state| Ok((state.kind, attributes::u32_network(state.value)?)))
        .collect::<Result<_, Malformed>>()?;
    Ok(Timeouts {
        family,
        protocol,
        policy,
    })
}

/// A request's payload: `nfgenmsg` of `table`'s family and its name as
/// `kind`, a name of 255 bytes at most and so never overlong.
fn request(table: &TableName, kind: u16) -> Result<Vec<u8>, super::sets::Refusal> {
    let mut writer = Writer::new();
    writer.string(kind, table.checked()?);
    let mut payload = vec![table.family.number(), VERSION, 0, 0];
    payload.extend_from_slice(&writer.bytes().unwrap_or_default());
    Ok(payload)
}

/// The request of a dump of a table's chains, rules or objects: the
/// message's type and its payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dump {
    message_type: u16,
    payload: Vec<u8>,
}

impl Dump {
    /// The request for every chain of `table`, asked as a dump. The kernel
    /// says the chains of every table of the family, whatever table the
    /// request names (`nf_tables_dump_chains`, measured on Linux 6.12): a
    /// reader keeps those whose table is its own.
    ///
    /// # Errors
    ///
    /// [`super::sets::Refusal::Name`] for a table's name `nf_tables` does
    /// not hold.
    pub fn chains(table: &TableName) -> Result<Self, super::sets::Refusal> {
        Self::of(table, GET_CHAIN, CHAIN_TABLE)
    }

    /// The request for every rule of `table`, asked as a dump: the kernel
    /// says those of the table named alone, chain by chain in the order the
    /// chains were declared.
    ///
    /// # Errors
    ///
    /// As [`Dump::chains`].
    pub fn rules(table: &TableName) -> Result<Self, super::sets::Refusal> {
        Self::of(table, GET_RULE, RULE_TABLE)
    }

    /// The request for every object of `table`, asked as a dump: the
    /// kernel says those of the table named alone.
    ///
    /// # Errors
    ///
    /// As [`Dump::chains`].
    pub fn objects(table: &TableName) -> Result<Self, super::sets::Refusal> {
        Self::of(table, GET_OBJECT, OBJECT_TABLE)
    }

    fn of(table: &TableName, message_type: u16, kind: u16) -> Result<Self, super::sets::Refusal> {
        Ok(Self {
            message_type,
            payload: request(table, kind)?,
        })
    }
}

impl Payload for Dump {
    fn message_type(&self) -> u16 {
        self.message_type
    }

    fn write(&self, bytes: &mut Buffer) {
        bytes.extend_from_slice(&self.payload);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::{any, proptest};

    use super::{
        Base, Chain, ChainKind, Dump, Hook, Listed, Named, Object, Policy, ReadChain, ReadObject,
        Rule, Timeouts,
    };
    use crate::attributes::{Malformed, Writer};
    use crate::nftables::expressions::{Expression, Immediate, Limit, Register, Unit, Verdict};
    use crate::nftables::{TableFamily, TableName};
    use crate::{Buffer, Payload, Readable};

    /// A dump's message's payload: `nfgenmsg` of the `inet` family, then
    /// what `write` writes.
    fn payload(write: impl FnOnce(&mut Writer)) -> Vec<u8> {
        let mut writer = Writer::new();
        write(&mut writer);
        [&[1, 0, 0, 0][..], &writer.bytes().expect("written")].concat()
    }

    fn atomos() -> TableName {
        TableName {
            family: TableFamily::Inet,
            name: "atomos".to_owned(),
        }
    }

    fn input() -> Chain {
        Chain {
            name: "input".to_owned(),
            base: Some(Base {
                kind: ChainKind::Nat,
                hook: Hook::Postrouting,
                priority: -450,
                policy: Policy::Drop,
            }),
        }
    }

    /// A chain's message as `nf_tables_fill_chain_info` writes it: its
    /// table, name and handle, then `chain`'s own attributes.
    fn chain_message(chain: &Chain) -> Vec<u8> {
        payload(|writer| {
            writer.string(1, "atomos").put(2, &9_u64.to_be_bytes());
            chain.write(writer);
            writer.u32_network(6, 3);
        })
    }

    /// Verifies: REQ-NETLINK-48, REQ-NETLINK-49. Technique: partition, a
    /// base chain of each hook, type and policy, and a chain only a jump
    /// reaches. Oracle: relation (written, then read back).
    /// A chain is written with its hook, priority, policy and type, and
    /// read back from a dump as the same chain with its handle.
    #[test]
    fn a_chain_is_read_back_as_written() {
        let mut chains = vec![
            Chain {
                name: "jumped".to_owned(),
                base: None,
            },
            input(),
        ];
        for (hook, kind, policy) in [
            (Hook::Prerouting, ChainKind::Filter, Policy::Accept),
            (Hook::Input, ChainKind::Route, Policy::Drop),
            (Hook::Forward, ChainKind::Filter, Policy::Drop),
            (Hook::Output, ChainKind::Route, Policy::Accept),
        ] {
            chains.push(Chain {
                name: format!("{hook:?}"),
                base: Some(Base {
                    kind,
                    hook,
                    priority: 300,
                    policy,
                }),
            });
        }
        for chain in chains {
            assert_eq!(
                ReadChain::read(0x0a03, &chain_message(&chain)),
                Ok(ReadChain::Chain {
                    table: "atomos".to_owned(),
                    handle: 9,
                    chain,
                })
            );
        }
    }

    /// Verifies: REQ-NETLINK-49, REQ-NETLINK-4. Technique: partition.
    /// Oracle: specification.
    /// A chain on a device's hook, of a hook, a policy or a type atomos
    /// does not write is read as foreign by its name; a message of another
    /// type, or without its handle, is none.
    #[test]
    fn a_chain_atomos_does_not_write_is_read_as_foreign() {
        let hooked = |number: u32, policy: u32, kind: &str, device: bool| {
            payload(|writer| {
                writer
                    .string(1, "atomos")
                    .put(2, &9_u64.to_be_bytes())
                    .string(3, "ingress")
                    .nest(4, |hook| {
                        hook.u32_network(1, number).u32_network(2, 0);
                        if device {
                            hook.string(3, "eth0");
                        }
                    })
                    .u32_network(5, policy)
                    .string(7, kind);
            })
        };
        for message in [
            hooked(0, 1, "filter", true),
            hooked(9, 1, "filter", false),
            hooked(0, 7, "filter", false),
            hooked(0, 1, "tproxy", false),
        ] {
            assert_eq!(
                ReadChain::read(0x0a03, &message),
                Ok(ReadChain::Foreign {
                    table: "atomos".to_owned(),
                    name: "ingress".to_owned(),
                })
            );
        }
        let chain = chain_message(&input());
        assert_eq!(ReadChain::read(0x0a06, &chain), Err(Malformed));
        assert_eq!(ReadChain::read(0x0a03, &chain[..2]), Err(Malformed));
        let handless = payload(|writer| {
            writer.string(1, "atomos").string(3, "input");
        });
        assert_eq!(ReadChain::read(0x0a03, &handless), Err(Malformed));
    }

    /// Verifies: REQ-NETLINK-49. Technique: partition. Oracle: relation.
    /// A rule of a dump is read with its table, chain, handle and
    /// expressions; one with none has none; a message of another type is
    /// none; and a rule is said as nft says one.
    #[test]
    fn a_rule_is_read_with_its_chain_handle_and_expressions() {
        let rule = Rule {
            chain: "input".to_owned(),
            expressions: vec![
                Expression::Counter,
                Expression::Immediate {
                    destination: Register::VERDICT,
                    data: Immediate::Verdict(Verdict::Accept),
                },
            ],
        };
        let message = payload(|writer| {
            writer
                .string(1, "atomos")
                .string(2, "input")
                .put(3, &17_u64.to_be_bytes());
            rule.write_expressions(writer, &[]);
        });
        assert_eq!(
            Listed::read(0x0a06, &message),
            Ok(Listed {
                table: "atomos".to_owned(),
                chain: "input".to_owned(),
                handle: 17,
                expressions: rule.expressions.clone(),
            })
        );
        let empty = payload(|writer| {
            writer
                .string(1, "atomos")
                .string(2, "input")
                .put(3, &18_u64.to_be_bytes());
        });
        assert_eq!(
            Listed::read(0x0a06, &empty).map(|listed| listed.expressions),
            Ok(Vec::new())
        );
        assert_eq!(Listed::read(0x0a03, &message), Err(Malformed));
        assert_eq!(Listed::read(0x0a06, &[1]), Err(Malformed));
        assert_eq!(
            rule.to_string(),
            "input\n  [ counter pkts 0 bytes 0 ]\n  [ immediate reg 0 accept ]"
        );
    }

    fn objects() -> Vec<Named> {
        vec![
            Named {
                name: "counted".to_owned(),
                object: Object::Counter,
            },
            Named {
                name: "carried".to_owned(),
                object: Object::Limit(Limit {
                    rate: 10,
                    unit: Unit::Minute,
                    burst: 5,
                    bytes: false,
                    over: false,
                }),
            },
            Named {
                name: "translated".to_owned(),
                object: Object::Timeouts(Timeouts {
                    family: 2,
                    protocol: 6,
                    policy: BTreeMap::from([(3, 7_440), (7, 120)]),
                }),
            },
        ]
    }

    /// An object's message as `nf_tables_fill_obj_info` writes it.
    fn object_message(named: &Named) -> Vec<u8> {
        payload(|writer| {
            writer
                .string(1, "atomos")
                .string(2, &named.name)
                .u32_network(3, named.object.kind().number());
            named.object.write(writer);
        })
    }

    /// Verifies: REQ-NETLINK-48, REQ-NETLINK-49. Technique: partition,
    /// each kind. Oracle: relation (written, then read back).
    /// A counter, a limit and a timeout policy are written with their data
    /// and read back from a dump as the same; a kind atomos does not write
    /// and a limit of a unit it does not write are read as foreign; a
    /// message of another type is none, and so is a timeout policy whose
    /// timeout is of another width.
    #[test]
    fn an_object_is_read_back_as_written() {
        for named in objects() {
            assert_eq!(
                ReadObject::read(0x0a12, &object_message(&named)),
                Ok(ReadObject::Object {
                    table: "atomos".to_owned(),
                    named,
                })
            );
        }
        let quota = payload(|writer| {
            writer.string(1, "atomos").string(2, "q").u32_network(3, 2);
        });
        let odd = payload(|writer| {
            writer
                .string(1, "atomos")
                .string(2, "q")
                .u32_network(3, 4)
                .nest(4, |data| {
                    data.put(1, &1_u64.to_be_bytes())
                        .put(2, &3_u64.to_be_bytes());
                });
        });
        for (message, kind) in [(quota, 2), (odd, 4)] {
            assert_eq!(
                ReadObject::read(0x0a12, &message),
                Ok(ReadObject::Foreign {
                    table: "atomos".to_owned(),
                    name: "q".to_owned(),
                    kind,
                })
            );
        }
        assert_eq!(
            ReadObject::read(0x0a06, &object_message(&objects()[0])),
            Err(Malformed)
        );
        // A timeout policy whose state's timeout is not four bytes.
        let short = payload(|writer| {
            writer
                .string(1, "atomos")
                .string(2, "translated")
                .u32_network(3, 7)
                .nest(4, |data| {
                    data.put(1, &2_u16.to_be_bytes())
                        .put(2, &[6])
                        .nest(3, |policy| {
                            policy.put(3, &[0, 1]);
                        });
                });
        });
        assert_eq!(ReadObject::read(0x0a12, &short), Err(Malformed));
    }

    /// Verifies: REQ-NETLINK-49. Technique: partition. Oracle:
    /// specification.
    /// A timeout policy read back holds one sent where every timeout sent
    /// is among the kernel's, of the same family and protocol.
    #[test]
    fn a_timeout_policy_read_back_holds_the_one_sent() {
        let sent = Timeouts {
            family: 2,
            protocol: 6,
            policy: BTreeMap::from([(3, 7_440)]),
        };
        let read = Timeouts {
            policy: BTreeMap::from([(1, 120), (3, 7_440)]),
            ..sent.clone()
        };
        assert!(sent.held_in(&read));
        assert!(!read.held_in(&sent));
        assert!(!sent.held_in(&Timeouts {
            protocol: 17,
            ..read.clone()
        }));
        assert!(!sent.held_in(&Timeouts { family: 10, ..read }));
    }

    /// Verifies: REQ-NETLINK-49, REQ-NETLINK-1. Technique: partition.
    /// Oracle: specification, `linux/netfilter/nf_tables.h`.
    /// The dumps of a table's chains, rules and objects are asked by its
    /// family and name, as `NFT_MSG_GETCHAIN`, `_GETRULE` and `_GETOBJ`; a
    /// name `nf_tables` does not hold is refused before anything is sent.
    #[test]
    fn a_table_s_chains_rules_and_objects_are_asked_by_its_name() {
        let expected = payload(|writer| {
            writer.string(1, "atomos");
        });
        let chains = Dump::chains(&atomos()).expect("a name");
        let rules = Dump::rules(&atomos()).expect("a name");
        let objects = Dump::objects(&atomos()).expect("a name");
        let asked: [(&dyn Payload, u16); 3] =
            [(&chains, 0x0a04), (&rules, 0x0a07), (&objects, 0x0a13)];
        for (request, message_type) in asked {
            let mut bytes = Buffer::new();
            request.write(&mut bytes);
            assert_eq!(request.message_type(), message_type);
            assert_eq!(&bytes[..], &expected[..]);
        }
        let nameless = TableName {
            family: TableFamily::Inet,
            name: String::new(),
        };
        assert!(Dump::chains(&nameless).is_err());
        assert!(Dump::rules(&nameless).is_err());
        assert!(Dump::objects(&nameless).is_err());
        assert_eq!(
            super::checked(&"c".repeat(256)),
            Err(crate::nftables::sets::Refusal::Name)
        );
        assert_eq!(super::checked("input"), Ok("input"));
    }

    /// Verifies: REQ-NETLINK-49. Technique: scenario. Oracle: the
    /// kernel's own dumps, captured on Linux 6.12 on 2027-01-01 from the
    /// ruleset of `tests/owned.rs` (table `constructs`), each asked as a
    /// socket's first request.
    /// The fuzzer's seeds -- the kernel's answers to the dumps of the
    /// chains, rules and objects of `constructs.nft` -- are read whole:
    /// the ruleset's table's eight chains among others, 53 rules none with
    /// an expression read as foreign, and five objects, none foreign.
    #[test]
    fn the_fuzzer_s_seeds_are_read_as_the_dumps_they_stand_for() {
        let mut chains: Vec<ReadChain> = Vec::new();
        let heard = crate::Requests::default()
            .framed(&Dump::chains(&atomos()).expect("a name"), 0)
            .answer()
            .read(&crate::seed("read_nftables_rules", "chains.bin"), |chain| {
                chains.push(chain);
            });
        assert_eq!(heard.expect("read"), crate::Heard::Dumped);
        // The kernel says the chains of every table of the family; those
        // of the ruleset's table are all atomos writes.
        let constructs = chains
            .iter()
            .filter(|chain| match chain {
                ReadChain::Chain { table, .. } | ReadChain::Foreign { table, .. } => {
                    table == "constructs"
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(constructs.len(), 8);
        assert!(
            constructs
                .iter()
                .all(|chain| matches!(chain, ReadChain::Chain { .. }))
        );
        let mut rules: Vec<Listed> = Vec::new();
        let heard = crate::Requests::default()
            .framed(&Dump::rules(&atomos()).expect("a name"), 0)
            .answer()
            .read(&crate::seed("read_nftables_rules", "rules.bin"), |rule| {
                rules.push(rule);
            });
        assert_eq!(heard.expect("read"), crate::Heard::Dumped);
        assert_eq!(rules.len(), 53);
        for rule in &rules {
            assert!(
                !rule
                    .expressions
                    .iter()
                    .any(|expression| matches!(expression, Expression::Foreign(_))),
                "{rule:?}"
            );
        }
        let mut objects: Vec<ReadObject> = Vec::new();
        let heard = crate::Requests::default()
            .framed(&Dump::objects(&atomos()).expect("a name"), 0)
            .answer()
            .read(
                &crate::seed("read_nftables_rules", "objects.bin"),
                |object| {
                    objects.push(object);
                },
            );
        assert_eq!(heard.expect("read"), crate::Heard::Dumped);
        assert_eq!(objects.len(), 5);
        assert!(
            objects
                .iter()
                .all(|object| matches!(object, ReadObject::Object { .. }))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NETLINK-49, REQ-NETLINK-4. Technique: property.
        /// Oracle: invariant.
        /// Property: any bytes are read as a chain, a rule and an object or
        /// refused, never a panic.
        #[test]
        fn any_bytes_are_read_as_a_chain_a_rule_an_object_or_refused(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            let _ = ReadChain::read(0x0a03, &bytes);
            let _ = Listed::read(0x0a06, &bytes);
            let _ = ReadObject::read(0x0a12, &bytes);
        }
    }
}
